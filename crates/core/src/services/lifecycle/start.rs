// SPDX-License-Identifier: Apache-2.0
use super::chain_rule::{self, Facts, Mode, Root};
use super::root_fd;
use super::*;
use crate::services::container::SandboxGate;
use crate::services::image::seal::Enforcing;
use crate::services::SignatureJudging;
use velarx_db::RecordState;
use velarx_nsid::Kind;
use velarx_types::digest::Digest;
use velarx_wire::chain::Chain;
use velarx_wire::request::{CgroupsMode, NetworkMode};

/// Who asks for a start of a container.  The digests of the images are
/// checked against what the user typed on the command that starts: the
/// engine takes none from a row of its store.
#[derive(Debug, Clone)]
pub enum StartCheck {
    /// A command of a user, with the digests (`sha256:...`) typed on it: of
    /// the image of the container, and of the images mounted in it.
    /// `option`: they were given by `--verify-image` (the `verify_image` of
    /// the REST start), not found in the references of a `run`: they are
    /// refused, by name, for a container whose digests are not enforced,
    /// and each must be the digest of an image the container was made from.
    User { digests: Vec<Digest>, option: bool },
    /// A command of a user that starts the containers of a pod (`pod
    /// start`, a play of Kubernetes YAML): the digests typed on it are for all the
    /// containers, each takes those that name its images.  Whether every
    /// digest names an image that starts, and every image enforced by name a
    /// digest,
    /// is [`ContainerService::check_pod_digests`], before the first
    /// container starts.
    Pod { digests: Vec<Digest> },
    /// No command line: the engine starts it (the restart policy, a
    /// dependency, a pod, the CRI, the start at boot).  The digests of the
    /// record of the container are all there is to check against, and a
    /// writer of the store can change them.
    Engine,
}

impl StartCheck {
    /// The digests a user typed on the command that starts (none: a start of
    /// the engine).
    pub fn typed(&self) -> &[Digest] {
        match self {
            StartCheck::User { digests, .. } | StartCheck::Pod { digests } => digests,
            StartCheck::Engine => &[],
        }
    }

    /// Refuse the digests typed for a start that checks nothing: the
    /// container `name` runs, or its monitor holds file systems it mounted
    /// before (`why`), so they would not be compared with anything.
    pub fn refuse_unchecked(&self, name: &str, why: &str) -> ContainerResult<()> {
        match self.typed() {
            [] => Ok(()),
            [first, ..] => Err(ContainerError::InvalidArgument(format!(
                "container {name}: --verify-image {}: {why}: nothing would be checked now; stop it, then start it with --verify-image",
                first
            ))),
        }
    }

    /// [`Self::refuse_unchecked`] for a container that runs: not for a
    /// member of a pod, which is not started and has no digest to be held
    /// to (the digests are for the members that start).
    pub fn refuse_running(&self, name: &str, why: &str) -> ContainerResult<()> {
        match self {
            StartCheck::Pod { .. } => Ok(()),
            _ => self.refuse_unchecked(name, why),
        }
    }
}

/// The restart by its policy of a run of a container that ended
/// ([`ContainerService::start_checked`]).
pub(super) struct PolicyRestart {
    /// When the run that ended started (the record's `started_at`)
    pub run: Option<String>,
    /// The restarts with this one
    pub count: u32,
}

/// The run directory, below a container's, of a monitor that only keeps
/// namespaces for it.
pub(super) const HOLD_DIR: &str = "hold";

/// What the start of a monitor is made of, beside its configuration.
struct MonitorStart<'a> {
    container: &'a ContainerRecord,
    config: &'a ContainerConfig,
    /// The run directory of the monitor.
    dir: &'a Path,
    netns: Option<&'a velarx_netkernel::netns::Netns>,
    /// The namespaces of the pod's sandbox the container joins, besides
    /// the network one
    pod_ns: &'a [(Kind, Arc<OwnedFd>)],
    /// The /dev/shm of the container, which the monitor holds
    shm: Option<&'a Arc<OwnedFd>>,
    restore: Option<&'a velarx_wire::monitor::client::Restore>,
    /// The monitor that serves the mounts, started before the overlays.
    early: Option<EarlyMonitor>,
}

/// A monitor that was started to serve, and waits for its configuration.
struct EarlyMonitor {
    launched: Launched,
    /// Closed: the monitor ends.
    sock: OwnedFd,
}

/// A monitor that was started.
struct Launched {
    daemon_end: MonitorConn,
    monitor_pid: Option<u32>,
    /// A process of its own, not the one this engine split from.
    own_monitor: bool,
    /// The number the monitor has the network namespace at.
    netns_number: i32,
    /// The numbers it has the other namespaces of a sandbox at
    pod_ns_numbers: Vec<i32>,
    moved: Option<tokio::task::JoinHandle<()>>,
    scope_dirs: Option<crate::services::scope::Dirs>,
    /// Where the log of the monitor was before it.
    chain_from: Option<u64>,
}

/// The sandbox of a pod without an infra container that a container is a
/// member of, and what of it the container joins.
struct SandboxJoin {
    pod: String,
    /// The namespaces to join besides the network one
    others: Vec<(Kind, Arc<OwnedFd>)>,
    /// The container is in the network namespace of the sandbox
    net: bool,
}

impl SandboxJoin {
    /// The descriptors the monitor of a member has the namespaces as.
    fn numbers(&self, netns: Option<i32>, pod_ns: &[i32]) -> Vec<(Kind, i32)> {
        let net = netns.filter(|_| self.net).map(|fd| (Kind::Net, fd));
        let others = self.others.iter().map(|(k, _)| *k);
        net.into_iter()
            .chain(others.zip(pod_ns.iter().copied()))
            .collect()
    }
}

/// The descriptors of the process `pid` that are the namespaces recorded
/// for the pod `pod`: what it keeps of them, those it is in through other
/// containers included, whose own processes may have ended.
fn pod_ns_held_by(
    records: &velarx_netkernel::netns::Records,
    pod: &str,
    pid: u32,
) -> io::Result<Vec<(Kind, i32)>> {
    Ok((records.load(pod)?.namespaces.iter())
        .filter_map(|(kind, id)| velarx_nsid::fd_of(pid, *kind, id).map(|fd| (*kind, fd)))
        .collect())
}

/// The lock of the start of a container, until it is dropped.
pub struct StartLock {
    _file: velarx_sys::flock::Held,
}

/// The start lock, held by the adopter of a container (the program of
/// `velarx_lock_core::start`): its release is noted for the replay of the
/// steps (a test with the feature `trace`), as the drop of the guards of the
/// other locks is.
pub(in crate::services) struct StartHeld {
    _lock: StartLock,
}

impl Drop for StartHeld {
    fn drop(&mut self) {
        velarx_lock_core::traced!(did_start(velarx_lock_core::start::Op::Unlock));
    }
}

/// Point the namespaces of the spec at SPEC_PATH whose kind PATHS names at
/// the path given there.
fn set_namespace_paths(spec_path: &Path, paths: &[(&str, String)]) -> io::Result<()> {
    let mut spec: serde_json::Value = serde_json::from_slice(&std::fs::read(spec_path)?)?;
    if let Some(list) = spec["linux"]["namespaces"].as_array_mut() {
        for ns in list.iter_mut() {
            if let Some((_, path)) = paths.iter().find(|(k, _)| ns["type"] == *k) {
                ns["path"] = serde_json::json!(path);
            }
        }
    }
    crate::container::spec_file::write(spec_path, &spec)
}

/// Where each chain of `mc` broke if the configuration of the monitor, which
/// hands it the digests of the layers, was not `written`.
fn say_unwritten(mc: &MonitorConfig, written: &io::Result<()>) {
    let (Some(image), Err(_)) = (mc.image.as_ref(), written) else {
        return;
    };
    let root = image.chain.as_ref().map(|p| (String::new(), p));
    let mounts = image.image_mounts.iter().filter_map(|v| {
        let plan = v.chain.as_ref()?;
        Some((format!("image mount {}: ", v.destination), plan))
    });
    for (scope, plan) in root.into_iter().chain(mounts) {
        Chain::resume(&scope, plan.total, plan.done, &[], &[]).broken(|| {
            (
                velarx_wire::monitor::proto::CONFIG_FILE.to_string(),
                "written".into(),
                "error".into(),
            )
        });
    }
}

/// What the monitor goes on from, if the debug log follows the chain: the
/// links the engine checked.
fn plan_of(chain: &Chain) -> Option<crate::monitor::config::ChainPlan> {
    chain.is_on().then(|| crate::monitor::config::ChainPlan {
        total: chain.total(),
        done: chain.done(),
        trail: chain.trail(),
        layers: chain.layers(),
        fuse_layers: chain.fuse_layers(),
    })
}

/// What enforces the digests of the mounts the driver handed over, in the
/// configuration of the monitor, and the chain of trust of each mount with
/// the links of its layers: the monitor goes on from them, checks
/// the mount it attaches and closes the chain.
fn say_enforced(
    image: &mut crate::monitor::config::ImageConfig,
    accepted: &root_fd::Accepted,
    chains: &mut dyn Iterator<Item = Option<Chain>>,
) {
    if let Some(e) = &accepted.root {
        image.verity = e.verity;
        if let Some(chain) = chains.next().flatten() {
            image.chain = plan_of(&chain);
        }
    }
    for (volume, e) in image.image_mounts.iter_mut().zip(&accepted.volumes) {
        volume.verity = e.verity;
        if let Some(chain) = chains.next().flatten() {
            volume.chain = plan_of(&chain);
        }
    }
}

/// The signature policy accepted the manifest of `image` at this start
/// (`judging`: how it was judged), in the debug log of the chain of trust,
/// whose links read the same bytes.
fn say_signature(
    scope: impl FnOnce() -> String,
    judging: SignatureJudging,
    image: &velarx_db::ImageRecord,
) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    let mode = match judging {
        SignatureJudging::Require(_) => "require",
        _ => "check",
    };
    tracing::debug!(
        "verity chain: {}signature {mode} -> {} manifest",
        scope(),
        image.manifest_digest
    );
}

/// How long the log of the monitor in `dir` is now.
fn monitor_log_len(dir: &Path) -> u64 {
    std::fs::metadata(dir.join(velarx_wire::monitor::proto::LOG_FILE)).map_or(0, |m| m.len())
}

/// The lines of the chain of trust (`verity chain:`) the monitor of `dir`
/// wrote to its log from offset `from` on, in the debug log of the engine:
/// the monitor does the checks of the layer images and the mount, and its
/// log is not the user's.
fn repeat_chain_lines(dir: &Path, from: u64) {
    use std::io::{Read, Seek};
    // (a start says a few lines per layer)
    const MAX: u64 = 1 << 20;
    let mut text = Vec::new();
    let read =
        std::fs::File::open(dir.join(velarx_wire::monitor::proto::LOG_FILE)).and_then(|mut f| {
            f.seek(std::io::SeekFrom::Start(from))?;
            f.take(MAX).read_to_end(&mut text)
        });
    if let Err(e) = read {
        tracing::debug!("the log of the monitor cannot be read: {e}");
        return;
    }
    for line in String::from_utf8_lossy(&text).lines() {
        if let Some(at) = line.find("verity chain: ") {
            tracing::debug!("{}", &line[at..]);
        }
    }
}

/// The digests typed on `--verify-image` (the `verify_image` of a start),
/// which are the texts of the request until here.
pub fn verify_image_digests(texts: &[String]) -> ContainerResult<Vec<Digest>> {
    texts
        .iter()
        .map(|d| {
            d.parse().map_err(|_| {
                ContainerError::InvalidArgument(format!(
                    "--verify-image {}: not a digest (sha256:<64 lowercase hex digits> or sha512:<128 lowercase hex digits>)",
                    velarx_types::printable(d)
                ))
            })
        })
        .collect()
}

/// The digest a stored record names (none: a tag): a text that is no digest
/// is a record the store has been modified in.
fn stored_digest(text: Option<&str>) -> ContainerResult<Option<Digest>> {
    text.map(|d| {
        d.parse().map_err(|e| {
            ContainerError::InvalidArgument(format!(
                "the container's record names the digest {}: not a digest: {e}; the store was modified",
                velarx_types::printable(d)
            ))
        })
    })
    .transpose()
}

/// An image a container of a pod starts from, for [`pod_digests_refusal`].
#[derive(Debug, Clone)]
pub struct MemberImage {
    pub container: String,
    /// How the container names it (the image, or the image mount)
    pub reference: String,
    /// The digest the container was made from (none: a tag)
    pub digest: Option<Digest>,
    /// The digest of the manifest the store has of it (none: no image)
    pub manifest: Option<Digest>,
    /// Why its digests are held (none: they are not)
    pub enforced: Option<&'static str>,
    /// Whether the node or the container asked for the digests to be
    /// enforced by name (not only held by default)
    pub asked: bool,
}

/// Why the digests `typed` do not fit the images of the containers a pod
/// starts, if they do not: every image whose enforcement was asked for by
/// name and made from a digest is named by one (an image held by default
/// goes by its record, as a plain start of a container does), and with
/// `option` (`--verify-image`, not the references of a play) each is the
/// digest of a held image or of its manifest, as `start --verify-image`
/// holds one container to.  This only decides what to refuse by name before
/// the first container starts: each start hashes its images against the
/// digests typed, whatever the records say.
pub fn pod_digests_refusal(
    images: &[MemberImage],
    typed: &[Digest],
    option: bool,
) -> Option<String> {
    if option && !typed.is_empty() && images.iter().all(|i| i.enforced.is_none()) {
        return Some("--verify-image: the digests of the images of the containers that start are not held (they have no root of trust, or the chain is turned off, or it cannot be held for them; see the debug log of a start): nothing holds the files to a digest".to_string());
    }
    for image in images {
        let (true, Some(why), Some(digest)) = (image.asked, image.enforced, &image.digest) else {
            continue;
        };
        if !typed.contains(digest) {
            return Some(format!(
                "container {}: {}: the container was made from the digest {digest}, and the command gives none to hold its image to: pass --verify-image {digest} ({why})",
                image.container, image.reference
            ));
        }
    }
    if option {
        let held = |d: &Digest| {
            images.iter().any(|i| {
                i.enforced.is_some()
                    && (i.digest.as_ref() == Some(d) || i.manifest.as_ref() == Some(d))
            })
        };
        if let Some(unused) = typed.iter().find(|d| !held(d)) {
            let made: Vec<String> = images
                .iter()
                .filter_map(|i| i.digest.as_ref().map(Digest::to_string))
                .collect();
            let made = if made.is_empty() {
                "they were made from no digest".to_string()
            } else {
                format!("they were made from {}", made.join(", "))
            };
            return Some(format!(
                "--verify-image {unused}: it names no image of the containers that start ({made})"
            ));
        }
    }
    None
}

/// The images mounted in a container (`--mount type=image`), by id, and
/// whether each was made from a digest.
fn mounted_images(config: &ContainerConfig) -> impl Iterator<Item = (&str, bool)> {
    config
        .mounts
        .iter()
        .filter_map(|m| m.image.as_ref())
        .map(|i| (i.image.as_str(), i.digest.is_some()))
}

/// What the signature policy is asked of an image held by default: a
/// signature must have satisfied a requirement of every name it has.
const SIGNED: &str = "the verity chain is held from a signature";

/// What a check of an image against a digest is about: the image and its
/// layers, and how the debug log names the check.
#[derive(Clone, Copy)]
pub(super) struct VerifyCtx<'a> {
    pub(super) reference: &'a str,
    pub(super) why: &'a str,
    pub(super) image: &'a velarx_db::ImageRecord,
    pub(super) layers: &'a [velarx_db::LayerRecord],
    /// The label of its lines in the debug log.
    pub(super) scope: &'a str,
    /// The settings of the container the chain of the check counts.
    pub(super) settings: usize,
    /// An image made from a tag is held to the signature the policy
    /// accepts (the root of the chain).
    pub(super) signature: bool,
}

impl ContainerService {
    /// This engine's command line up to its command (`velarx --config
    /// PATH`): what units run (generate systemd).
    pub fn engine_command(&self) -> Option<Vec<std::ffi::OsString>> {
        self.supervision.engine_command.clone()
    }

    /// The run directory of the monitor of a container.
    pub fn mon_dir(&self, id: &str) -> PathBuf {
        self.state_dir.join("mon").join(&id[..id.len().min(12)])
    }

    /// The log file of a container with the `k8s-file` driver.
    pub fn log_file(&self, id: &str) -> PathBuf {
        self.log_dir(id).join("container.log")
    }

    /// Whether the container is created without a session keyring of its
    /// own (`[containers] keyring = false`): refused when its runtime has no
    /// such option.  The RUN containers of a build do not read the setting
    /// (as buildah): rootless they have no keyring of their own when the
    /// runtime has the option (a default, not something asked for: a
    /// runtime without it makes them one), as root ones always have.
    fn no_new_keyring(&self, runtime: &Path, config: &ContainerConfig) -> ContainerResult<bool> {
        if config.build_hold.is_some() {
            return Ok(
                velarx_base::conf::rootless()? && crate::container::has_no_new_keyring(runtime)
            );
        }
        if self.containers_config.keyring {
            return Ok(false);
        }
        if !crate::container::has_no_new_keyring(runtime) {
            return Err(ContainerError::InvalidArgument(format!(
                "no session keyring of its own ([containers] keyring = false) \
                 needs an OCI runtime with `create --no-new-keyring` (crun, krun, runc and youki \
                 have it): {} has not",
                runtime.display()
            )));
        }
        Ok(true)
    }

    /// The cgroup manager and the cgroups path of a container whose
    /// monitor the server puts in the container's own cgroups (`monitor`
    /// next to `container`): none for the engine of a command under a
    /// service manager, a systemd path or the engine's own scope.
    fn server_monitor_cgroup<'a>(
        &self,
        config: &'a ContainerConfig,
    ) -> Option<(Arc<crate::services::cgroup::CgroupManager>, &'a str)> {
        match (&self.cgroup_manager, &config.cgroups_path) {
            (Some(cm), Some(path))
                if !self.caller_supervised
                    && !crate::services::cgroups_mode::is_systemd_path(path)
                    && crate::services::cgroups_mode::engine_scope_dir(path).is_none() =>
            {
                Some((cm.clone(), path.as_str()))
            }
            _ => None,
        }
    }

    pub(crate) fn monitor_config(
        &self,
        container: &ContainerRecord,
        config: &ContainerConfig,
    ) -> ContainerResult<MonitorConfig> {
        let short = &container.id[..container.id.len().min(12)];
        let runtime = self.runtime_for(config);
        if !runtime.runtime_path().is_file() {
            return Err(ContainerError::InvalidArgument(format!(
                "the OCI runtime of the container ({}) is not there anymore: {}",
                config
                    .runtime_name
                    .clone()
                    .unwrap_or_else(|| runtime.name()),
                runtime.runtime_path().display()
            )));
        }
        let console_socket = config
            .tty
            .then(|| self.state_dir.join("mon").join(format!("{short}.console")));
        let bundle = self.bundle_dir(&container.id);
        let image = self.image_config(container, config)?;
        let mc = MonitorConfig {
            auto_remove: config.auto_remove,
            id: container.id.clone(),
            public_rootfs: crate::userns::rootless::public_rootfs(
                &bundle,
                &container.id,
                &config.uid_mappings,
            )?,
            runtime: runtime.runtime_path().to_path_buf(),
            runtime_args: super::super::cgroups_mode::runtime_args_for(
                runtime.args(),
                config.cgroups,
                config.cgroups_path.as_deref(),
                runtime.runtime_path(),
            ),
            runtime_root: self.runtime.state_dir().to_path_buf(),
            open_files: velarx_base::hardening::original_open_files(),
            no_new_keyring: self.no_new_keyring(runtime.runtime_path(), config)?,
            create_config: crate::container::has_crun_options(runtime.runtime_path()),
            bundle: self.bundle_dir(&container.id),
            tty: config.tty,
            group_add: config.group_add.clone(),
            groups_strict: config.groups_strict,
            groups_image_first: config.groups_image_first,
            env_has_home: config.env.iter().any(|e| e.starts_with("HOME=")),
            stdin_open: config.stdin_open,
            console_socket,
            log: self.log_config_of(container, config),
            drain_ms: self.containers_config.output_drain_ms,
            client_stall_ms: self
                .containers_config
                .client_stall_secs
                .saturating_mul(1000),
            timeout_secs: config.timeout,
            health: health_config(config),
            stop_signal: stop_settings(config).0,
            stop_timeout_secs: u64::from(stop_settings(config).1),
            restart: crate::monitor::restart::RestartConfig {
                policy: config.restart_policy.clone(),
                count: 0,
            },
            sdnotify: config.sdnotify,
            image,
            hold_ports: Vec::new(),
            settle: None,
            // The monitor of a unit's container is the unit's main process.
            leave_parent: self.supervision.notify_socket.is_some(),
            // (set by `create_in_monitor_with`: the descriptors it passes)
            fds: Default::default(),
            preserve_holes: self.supervision.preserve_holes.clone(),
            pod_ns: Vec::new(),
            hold: false,
            notify_label: notify_label(config),
            private_mounts: !mounts_reach_the_host(config),
            seccomp_notifier: None,
            pid_file: config.pid_file.as_ref().map(PathBuf::from),
            monitor_pid_file: config.conmon_pid_file.as_ref().map(PathBuf::from),
            build_hold: config
                .build_hold
                .as_deref()
                .map(|h| self.image_service.hold_path(h)),
        };
        Ok(mc)
    }

    /// Why the fs-verity digests of the manifests are enforced for the
    /// container, if they are: the node's `[storage] composefs_digests =
    /// "require"` or the container's `--security-opt verity=enforce`.
    pub fn digests_enforced(&self, config: &ContainerConfig) -> Option<&'static str> {
        let enforcing = Enforcing::of(
            self.image_service.verity_pull_only(),
            self.image_service.composefs_digests(),
            config.security_opt.verity_enforce,
        );
        (enforcing != Enforcing::No).then(|| enforcing.reason())
    }

    /// Why the chain is not held by default for the container, if it was
    /// asked not to be: `--security-opt verity=off` or `[storage]
    /// verity_chain = "off"`.  Refused where signatures or digests are
    /// required (a container only tightens what the node asks).
    pub(in crate::services) fn verity_off(
        &self,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<&'static str>> {
        use velarx_config::VerityChain;
        let why = match (self.image_service.verity_chain(), config.security_opt.verity_off) {
            (VerityChain::Require, true) => {
                return Err(ContainerError::InvalidArgument(
                    "--security-opt verity=off: [storage] verity_chain is \"require\": the chain of trust cannot be turned off".into(),
                ))
            }
            (_, true) => "--security-opt verity=off",
            (VerityChain::Off, false) => "[storage] verity_chain is \"off\"",
            _ => return Ok(None),
        };
        let required = match (self.digests_enforced(config), self.signature_judged(config)) {
            (Some(why), _) | (_, Some(SignatureJudging::Require(why))) => Some(why),
            _ => None,
        };
        match required {
            Some(required) => Err(ContainerError::InvalidArgument(format!(
                "{why}: {required}: what is required is held by the chain of trust, which cannot be turned off"
            ))),
            None => Ok(Some(why)),
        }
    }

    /// The images the containers `records` start from, which `typed` must
    /// fit (see [`pod_digests_refusal`]): refused by name before the first
    /// of them starts.  The digests recorded only say which to ask for.
    pub async fn check_pod_digests(
        &self,
        records: &[ContainerRecord],
        typed: &[Digest],
        option: bool,
    ) -> ContainerResult<()> {
        let mut images = Vec::new();
        for record in records {
            let config: ContainerConfig = serde_json::from_str(&record.config)?;
            let container = config.name.clone().unwrap_or_else(|| record.id.clone());
            let asked = self.digests_enforced(&config);
            let root = (config.rootfs.is_none())
                .then_some((record.image_id.as_str(), config.pinned.is_some()));
            let targets: Vec<_> = root.into_iter().chain(mounted_images(&config)).collect();
            let enforced = match asked {
                Some(why) => Some(why),
                // (held by default where every image of the member can be)
                None => {
                    let off = self.verity_off(&config)?;
                    self.held_by_default(
                        &format!("container {container}"),
                        &targets,
                        &[],
                        typed,
                        off,
                    )
                    .await?
                    .ok()
                    .map(|_| Enforcing::Record.reason())
                }
            };
            let manifest = match config.rootfs {
                None => Some(
                    self.image_of_start(&[], &record.image_id)
                        .await?
                        .manifest_digest,
                ),
                Some(_) => None,
            };
            images.push(MemberImage {
                container: container.clone(),
                reference: config.image.clone(),
                digest: config.pinned.as_ref().map(|p| p.digest),
                manifest,
                enforced,
                asked: asked.is_some(),
            });
            for m in &config.mounts {
                if let Some(image) = &m.image {
                    images.push(MemberImage {
                        container: container.clone(),
                        reference: format!("--mount type=image,source={}", image.image),
                        digest: stored_digest(image.digest.as_deref())?,
                        manifest: Some(
                            self.image_of_start(&[], &image.image)
                                .await?
                                .manifest_digest,
                        ),
                        enforced,
                        asked: asked.is_some(),
                    });
                }
            }
        }
        match pod_digests_refusal(&images, typed, option) {
            Some(why) => Err(ContainerError::InvalidArgument(why)),
            None => Ok(()),
        }
    }

    /// The check at every start of what the monitor will mount, before it
    /// is spawned: the stored manifest of the image of the container, and
    /// of each image mounted in it, is the one its id names and agrees with
    /// the records of the layers; the fs-verity digests that the monitor
    /// holds the EROFS images against come from that manifest, into the
    /// monitor's own configuration (the tmpfs of the run directory), never
    /// from the bundle.  A restart by the monitor (restart policy, health
    /// checks) keeps the file systems it mounted and checks nothing again.
    async fn verify_start_chain(
        &self,
        container: &ContainerRecord,
        config: &ContainerConfig,
        mc: &mut MonitorConfig,
        check: &StartCheck,
        judged: &[(String, velarx_db::ImageRecord)],
    ) -> ContainerResult<()> {
        let name = config.name.as_deref().unwrap_or(&container.id);
        // (asked for by name: the manifest's digests; else the chain the
        // engine holds by default, where every image of the container can)
        let asked = self.digests_enforced(config);
        // (none: a start of the engine, which has only the record to go by)
        let (user, option) = match check {
            StartCheck::User { digests, option } => (Some(digests.as_slice()), *option),
            StartCheck::Pod { digests } => (Some(digests.as_slice()), false),
            StartCheck::Engine => (None, false),
        };
        let typed = user.unwrap_or_default();
        let (held, off) = match asked {
            Some(_) => (Vec::new(), None),
            None => match self
                .default_roots(
                    container,
                    config,
                    mc,
                    judged,
                    typed,
                    self.verity_off(config)?,
                )
                .await?
            {
                Ok(roots) => (roots, None),
                Err(why) => (Vec::new(), Some(why)),
            },
        };
        let enforced = asked.or((!held.is_empty()).then(|| Enforcing::Record.reason()));
        let enforcing = match asked {
            Some(_) => self
                .image_service
                .enforcing(config.security_opt.verity_enforce),
            None if enforced.is_some() => Enforcing::Record,
            None => Enforcing::No,
        };
        // (held by default, a start that types none goes by the digest of
        // the record: only what was asked for by name refuses it)
        let user = match asked {
            Some(_) => user,
            None => user.filter(|d| !d.is_empty()),
        };
        if enforced.is_none() && mc.image.is_some() {
            match off {
                Some(why) => tracing::debug!("verity chain: OFF ({why})"),
                None => tracing::debug!("verity chain: OFF"),
            }
        }
        if option && !typed.is_empty() && enforced.is_none() {
            return Err(ContainerError::InvalidArgument(format!(
                "container {name}: --verify-image: the digests of its images are not held ({}): nothing holds the files to a digest",
                off.unwrap_or("not asked for by name, and the images have no root of trust to hold")
            )));
        }
        // (enforced, the root file system must be the one made from the
        // layers: without the bundle's file the monitor would mount none
        // and the container would run on whatever its directory holds)
        if let Some(why) = asked {
            if !mc
                .image
                .as_ref()
                .is_some_and(|i| i.mount_rootfs && i.rootfs_dir.is_none())
            {
                return Err(ContainerError::InvalidArgument(format!(
                    "container {name}: {why}: its root file system is not made from the layers of its image (the bundle has no {}, or the container has a --rootfs directory): the store was modified",
                    velarx_fuse::plan::FILE
                )));
            }
        }
        // (a container of an image has the plan of its root file system in
        // its bundle from its create on: without it the runtime would run
        // the container on the empty directory of the bundle)
        if config.rootfs.is_none()
            && !velarx_fuse::plan::file(&self.bundle_dir(&container.id), "").exists()
        {
            return Err(ContainerError::InvalidArgument(format!(
                "container {name}: its bundle has no {}, the plan of its root file system: the container was made by another version of Velarx or the store was modified; remove it and create it again",
                velarx_fuse::plan::FILE
            )));
        }
        // (the check of the create, again: the node's `require` may have been
        // set since)
        if let Some(why) = asked {
            let artifacts = self.bundle_dir(&container.id).join("artifacts");
            if config
                .mounts
                .iter()
                .any(|m| Path::new(&m.source).starts_with(&artifacts))
            {
                return Err(ContainerError::InvalidArgument(format!(
                    "container {name}: {why}: an artifact mounted (`--mount type=artifact`, or an image volume that names one) is files, which state no fs-verity digest to check"
                )));
            }
        }
        let Some(image) = mc.image.as_mut() else {
            return Ok(());
        };
        let refuse = |e: velarx_types::ImageError| {
            ContainerError::InvalidArgument(format!("container {name}: {e}"))
        };
        image.enforce = enforced.is_some();
        // (the digests typed that verified an image of the container)
        let mut used: Vec<Digest> = Vec::new();
        let mut chain = Chain::off();
        if image.mount_rootfs {
            let record = self.image_of_start(judged, &container.image_id).await?;
            let layers = self.image_layers(&record).await?;
            if let Some(why) = enforced {
                // The chain starts from a digest the user typed on the
                // command that starts the container; the record of the
                // container only says which one to ask for.
                let record_digest = config.pinned.as_ref().map(|p| p.digest);
                let ctx = VerifyCtx {
                    reference: &config.image,
                    why,
                    image: &record,
                    layers: &layers,
                    scope: "",
                    settings: usize::from(config.pinned.is_some()) + 1,
                    signature: held.first() == Some(&Root::Signature),
                };
                let verified = self
                    .verify_root(user, record_digest, &ctx)
                    .await
                    .map_err(refuse)?;
                let (c, verified) = verified;
                chain = c;
                let verified = verified.map(|(v, digest)| {
                    used.push(digest);
                    v
                });
                if let (Some(v), Some(pinned)) = (&verified, &config.pinned) {
                    crate::services::check_taken(
                        &config.image,
                        why,
                        &pinned.taken,
                        v.config(),
                        config,
                        &chain,
                    )
                    .map_err(refuse)?;
                    chain.link(|| format!("{} config -> settings", v.config().digest()));
                }
                if verified.is_some() {
                    let spec = self.bundle_dir(&container.id).join("config.json");
                    let spec: serde_json::Value = std::fs::read(&spec)
                        .map_err(ContainerError::from)
                        .and_then(|b| serde_json::from_slice(&b).map_err(ContainerError::from))
                        .inspect_err(|_| {
                            chain.broken(|| {
                                ("spec process".into(), "config.json".into(), "error".into())
                            })
                        })?;
                    crate::services::check_spec(&config.image, why, &spec, config, &chain)
                        .map_err(refuse)?;
                    chain.link(|| "settings -> spec process".to_string());
                }
            }
            self.image_service
                .start_digests_in(&record, &layers, enforcing, &chain)
                .map_err(refuse)?;
            image.chain = plan_of(&chain);
        }
        let volumes = config
            .mounts
            .iter()
            .filter_map(|m| Some((m, m.image.as_ref()?)));
        let root_held = image.mount_rootfs;
        for (n, (volume, (mount, mounted))) in
            image.image_mounts.iter_mut().zip(volumes).enumerate()
        {
            let position = n + usize::from(root_held);
            // (the label of its lines in the debug log)
            let scope = match enforced.is_some() && tracing::enabled!(tracing::Level::DEBUG) {
                true => format!("image mount {}: ", mount.target),
                false => String::new(),
            };
            let mut chain = Chain::off();
            let record = self.image_of_start(judged, &mounted.image).await?;
            let layers = self.image_layers(&record).await?;
            let reference = match &mounted.digest {
                Some(digest) => format!("--mount type=image,source=@{digest}"),
                None => format!(
                    "--mount type=image,source={}",
                    &record.id[..record.id.len().min(12)]
                ),
            };
            if let Some(why) = enforced {
                let ctx = VerifyCtx {
                    reference: &reference,
                    why,
                    image: &record,
                    layers: &layers,
                    scope: &scope,
                    settings: 0,
                    signature: held.get(position) == Some(&Root::Signature),
                };
                let (c, verified) = self
                    .verify_root(user, stored_digest(mounted.digest.as_deref())?, &ctx)
                    .await
                    .map_err(refuse)?;
                chain = c;
                if let Some((_, digest)) = verified {
                    used.push(digest);
                }
            }
            self.image_service
                .start_digests_in(&record, &layers, enforcing, &chain)
                .map_err(|e| {
                    refuse(velarx_types::ImageError::Invalid(format!(
                        "{reference}: {e}"
                    )))
                })?;
            volume.chain = plan_of(&chain);
        }
        // (a digest given for no image of the container is an option that is
        // not honoured: a typo, another container's, or a record that no
        // longer says the container was made from a digest)
        if let Some(unused) = typed.iter().find(|d| option && !used.contains(d)) {
            let made: Vec<String> = config
                .pinned
                .iter()
                .map(|p| p.digest.to_string())
                .chain(
                    config
                        .mounts
                        .iter()
                        .filter_map(|m| m.image.as_ref()?.digest.clone()),
                )
                .collect();
            let made = if made.is_empty() {
                "it was made from no digest".to_string()
            } else {
                format!("it was made from {}", made.join(", "))
            };
            return Err(ContainerError::InvalidArgument(format!(
                "container {name}: --verify-image {unused}: it names no image of the container ({made})"
            )));
        }
        Ok(())
    }

    /// The root of trust of each image of the container (the root file
    /// system first, then the images mounted in it) when the chain is held
    /// to the record of each by default, else why not: the first image that
    /// cannot be held gives the reason, and the container holds none (the
    /// monitor enforces for all its mounts or for none).
    async fn default_roots(
        &self,
        container: &ContainerRecord,
        config: &ContainerConfig,
        mc: &MonitorConfig,
        judged: &[(String, velarx_db::ImageRecord)],
        typed: &[Digest],
        off: Option<&'static str>,
    ) -> ContainerResult<Result<Vec<Root>, &'static str>> {
        let Some(image) = mc.image.as_ref() else {
            return Ok(Err("no image"));
        };
        let root = image
            .mount_rootfs
            .then_some((container.image_id.as_str(), config.pinned.is_some()));
        let targets: Vec<_> = root.into_iter().chain(mounted_images(config)).collect();
        let name = format!(
            "container {}",
            config.name.as_deref().unwrap_or(&container.id)
        );
        self.held_by_default(&name, &targets, judged, typed, off)
            .await
    }

    /// [`Self::default_roots`] for the images `targets` (an image id and
    /// whether the container was made from a digest of it); `name` says what
    /// is started in the errors.
    pub(super) async fn held_by_default(
        &self,
        name: &str,
        targets: &[(&str, bool)],
        judged: &[(String, velarx_db::ImageRecord)],
        typed: &[Digest],
        off: Option<&'static str>,
    ) -> ContainerResult<Result<Vec<Root>, &'static str>> {
        let mut roots = Vec::new();
        for &(id, digest) in targets {
            let record = self.image_of_start(judged, id).await?;
            let layers = self.image_layers(&record).await?;
            let keys: Vec<_> = layers.iter().map(|l| l.key).collect();
            let mut facts = Facts {
                asked: Enforcing::No,
                require: self.image_service.verity_chain() == velarx_config::VerityChain::Require,
                off,
                driver: !self.image_service.verity_pull_only(),
                fsverity: self.image_service.fsverity_on(),
                complete: !record.is_lazy,
                sealed: self.db.layers_sealed(&keys).await?,
                // (a digest typed on the command that names the manifest is
                // a digest passed, as the one the container was made from)
                digest: digest || typed.contains(&record.manifest_digest),
                signed: false,
            };
            // (the signature policy judges only an image with no digest to
            // hold, and that nothing else keeps from being held: a stored
            // signature is no root, the policy of now must accept it)
            let signed = Facts {
                signed: true,
                ..facts
            };
            if chain_rule::mode(&signed) == Mode::Record(Root::Signature) {
                let (stored, tags) = self.image_service.get_with_tags(id).await?;
                let judge = |judging| {
                    self.image_service
                        .verify_stored(id, &stored, &tags, judging)
                };
                // (signatures that do not hold the image are no root only
                // where the policy of now accepts it without one: where it
                // requires one, the store was modified, or the policy
                // changed since the pull, and the start is refused, not
                // held to nothing)
                facts.signed = match judge(SignatureJudging::Require(SIGNED)).await {
                    Ok(()) => true,
                    Err(_) => {
                        judge(SignatureJudging::Policy)
                            .await
                            .map_err(|e| ContainerError::InvalidArgument(format!("{name}: {e}")))?;
                        false
                    }
                };
            }
            match chain_rule::mode(&facts) {
                Mode::Record(root) => roots.push(root),
                Mode::Off(why) => return Ok(Err(why)),
                Mode::Refuse(why) => {
                    return Err(ContainerError::InvalidArgument(format!(
                        "{name}: [storage] verity_chain is \"require\": the chain of trust of the image {id} cannot be held: {why}"
                    )))
                }
                Mode::Manifest(_) => unreachable!("nothing was asked for by name"),
            }
        }
        Ok(match roots.is_empty() {
            true => Err("no image"),
            false => Ok(roots),
        })
    }

    /// Hold the stored image to the digest of its reference: the image and
    /// the digest it hashes back to.  `recorded`: the digest the container was
    /// made from (none: a tag, which resolves in the store and has nothing to
    /// verify).  `typed`: the digests on the command of a user that starts it
    /// (none: a start of the engine, which has only the record to go by); if
    /// the container was made from a digest and the command gives none (or
    /// not the right one) the start is refused, whatever the record says.
    pub(super) async fn verify_root(
        &self,
        typed: Option<&[Digest]>,
        recorded: Option<Digest>,
        ctx: &VerifyCtx<'_>,
    ) -> velarx_types::ImageResult<(Chain, Option<(velarx_types::Image, Digest)>)> {
        let VerifyCtx {
            reference,
            why,
            image,
            layers,
            scope,
            ..
        } = *ctx;
        // (made from a tag, a digest typed that names the manifest is the
        // root of its chain)
        let recorded = recorded.or_else(|| {
            typed.and_then(|t| t.iter().copied().find(|d| *d == image.manifest_digest))
        });
        // (made from a tag held by its signature: the signature is over the
        // digest of the stored manifest, which the configuration and the
        // layers are hashed back to as to a digest typed)
        if recorded.is_none() && ctx.signature {
            let chain = Chain::new(scope, crate::services::links(0, 0, layers.len()));
            chain.link(|| format!("root SIGNATURE {}", image.manifest_digest));
            chain.add(|| image.manifest_digest.to_string());
            crate::services::verify(
                reference,
                &image.manifest_digest,
                why,
                image,
                layers,
                &Default::default(),
                &chain,
            )?;
            return Ok((chain, None));
        }
        // (made from a tag: it resolves in the store, nothing to verify)
        let Some(recorded) = recorded else {
            let chain = Chain::new(scope, crate::services::links_of_tag(layers.len()));
            chain.link(|| format!("root NONE {}", image.manifest_digest));
            chain.add(|| image.manifest_digest.to_string());
            return Ok((chain, None));
        };
        let digests: Vec<Digest> = match typed {
            None => vec![recorded],
            Some([]) => {
                return Err(velarx_types::ImageError::Invalid(format!(
                    "{reference}: the container was made from the digest {recorded}, and the command gives none to hold its image to: pass --verify-image {recorded} ({why})"
                )));
            }
            Some(typed) => typed.to_vec(),
        };
        // (with several digests typed, those of the other images of the
        // command do not verify this one: the chain of the one that does is
        // said, or of the first if none does, the one of the error)
        let quiet = digests.len() > 1;
        let mut errors = Vec::new();
        let mut first_chain = None;
        for digest in digests.iter().copied() {
            let (chain, verified) = self.verify_one(typed.is_some(), digest, ctx, quiet).await?;
            match verified {
                Ok(v) => {
                    chain.speak();
                    return Ok((chain, Some((v, digest))));
                }
                Err(e) => {
                    first_chain.get_or_insert(chain);
                    errors.push(e)
                }
            }
        }
        if let Some(chain) = first_chain {
            chain.speak();
        }
        // (a command that gives a digest for another image of the command
        // does not make a container made from a digest start without its own)
        let first = errors.swap_remove(0);
        Err(if typed.is_some() && !digests.contains(&recorded) {
            velarx_types::ImageError::Invalid(format!(
                "{first}; the container was made from {recorded}, which the command does not give"
            ))
        } else {
            first
        })
    }

    /// [`verify_root`] from `digest`, typed or (not `typed`) recorded, on a
    /// chain of its own that the debug log says, or (`held`) keeps until it
    /// speaks: the error of
    /// the store (the indexes cannot be read), or the chain and the result
    /// of the check.
    async fn verify_one(
        &self,
        typed: bool,
        root: Digest,
        ctx: &VerifyCtx<'_>,
        held: bool,
    ) -> velarx_types::ImageResult<(Chain, velarx_types::ImageResult<velarx_types::Image>)> {
        let VerifyCtx {
            reference,
            why,
            image,
            layers,
            scope,
            settings,
            ..
        } = *ctx;
        let indexes = self.image_service.pinned_indexes(&root, image).await;
        let indirect = indexes.as_ref().map_or(0, |indexes| {
            crate::services::index_links(&root, &image.manifest_digest, indexes)
        });
        let chain = Chain::new(
            scope,
            crate::services::links(indirect, settings, layers.len()),
        );
        let chain = if held { chain.held_back() } else { chain };
        match typed {
            true => chain.link(|| format!("root typed {root}")),
            false => chain.link(|| format!("root RECORDED {root}")),
        }
        chain.add(|| root.to_string());
        let indexes = indexes
            .inspect_err(|_| chain.broken(|| ("index".into(), root.to_string(), "error".into())))?;
        let verified =
            crate::services::verify(reference, &root, why, image, layers, &indexes, &chain);
        Ok((chain, verified))
    }

    /// What the monitor serves and mounts: the root file system of the
    /// container and the images mounted in it.
    pub(super) fn image_config(
        &self,
        container: &ContainerRecord,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<crate::monitor::config::ImageConfig>> {
        let bundle = self.bundle_dir(&container.id);
        let writable = self.writable_paths(&container.id)?;
        let spec = velarx_fuse::plan::file(&bundle, "");
        let mount_rootfs = spec.exists();
        let image_mounts: Vec<_> = config
            .mounts
            .iter()
            .filter_map(|m| m.image.as_ref().map(|i| (m, i)))
            .enumerate()
            .map(|(n, (m, i))| crate::monitor::config::ImageVolume {
                spec: velarx_fuse::plan::file(&bundle.join("imagevol"), &format!("{n}.")),
                subpath: i.subpath.clone(),
                target: std::path::PathBuf::from(&m.source),
                destination: m.target.clone(),
                chain: None,
                verity: Default::default(),
            })
            .collect();
        let overlay_volumes: Vec<_> = config
            .mounts
            .iter()
            .filter_map(|m| {
                let ov = m.overlay.as_ref()?;
                let lower = ov.lower.as_ref()?;
                let target = std::path::PathBuf::from(&m.source);
                let (upper, work, discard) = match (&ov.upperdir, &ov.workdir) {
                    (Some(u), Some(w)) => (u.into(), w.into(), false),
                    // next to the mount point, in the bundle
                    _ => (
                        target.with_extension("upper"),
                        target.with_extension("work"),
                        true,
                    ),
                };
                Some(crate::monitor::config::OverlayVolume {
                    lower: lower.into(),
                    lower_in: ov
                        .lower_in
                        .as_ref()
                        .map(|i| (i.root.clone().into(), i.path.clone())),
                    upper_in: ov
                        .upper_in
                        .as_ref()
                        .map(|i| (i.root.clone().into(), i.path.clone())),
                    work_in: ov
                        .work_in
                        .as_ref()
                        .map(|i| (i.root.clone().into(), i.path.clone())),
                    upper,
                    work,
                    target,
                    discard,
                    owner: ov.owner.map(|o| (o.uid, o.gid)),
                })
            })
            .collect();
        let subpath_volumes: Vec<_> = config
            .mounts
            .iter()
            .filter_map(|m| {
                Some(crate::monitor::config::SubpathVolume {
                    volume: m.subpath_root.as_ref()?.into(),
                    subpath: m.subpath_in_root()?,
                    target: m.source.clone().into(),
                    no_follow: false,
                })
            })
            .chain(config.pinned_sources.iter().cloned())
            .collect();
        let rootfs_dir = config
            .rootfs
            .as_ref()
            .map(|d| crate::monitor::config::RootfsMount {
                path: d.path.clone(),
                overlay: d.overlay,
                uid_mappings: d.uid_mappings.clone(),
                gid_mappings: d.gid_mappings.clone(),
                identity: d.identity,
                stable: d.stable.clone(),
            });
        if !mount_rootfs
            && rootfs_dir.is_none()
            && image_mounts.is_empty()
            && overlay_volumes.is_empty()
            && subpath_volumes.is_empty()
        {
            return Ok(None);
        }
        // (an engine without monitors of its own, the unit tests, makes no
        // image file system)
        if self.monitor_env.is_none() {
            return Ok(None);
        }
        Ok(Some(crate::monitor::config::ImageConfig {
            spec,
            overlay: writable.upper.parent().unwrap_or(&bundle).to_path_buf(),
            upper: Some(writable.upper),
            work: writable.work,
            rootfs: bundle.join("rootfs"),
            mount_rootfs,
            enforce: false,
            debug: tracing::enabled!(tracing::Level::DEBUG),
            chain: None,
            verity: Default::default(),
            rootfs_dir,
            translate: Some(self.translation(&config.uid_mappings, &config.gid_mappings)),
            // (wherever the monitor is: its scope, `split`'s runtime cgroup,
            // or where it was started for `no-conmon`; `disabled` touches none)
            servers_in_cgroup: config.cgroups != CgroupsMode::Disabled,
            userxattr: crate::userns::rootless::in_user_namespace()?,
            mount_label: mount_label(config),
            image_mounts,
            overlay_volumes,
            subpath_volumes,
        }))
    }

    /// Wait until the monitor of a previous run is gone.
    pub(super) async fn wait_monitor_gone(&self, dir: &Path) -> ContainerResult<()> {
        // (by its lock: one that is ending removed its socket already, and
        // the next monitor of the directory cannot take the lock until it
        // is gone; by its socket, one of another version, which takes none)
        let dir = dir.to_path_buf();
        let at = dir.clone();
        let monitor = tokio::task::spawn_blocking(move || match monitor_alive(&at) {
            Some(m) => Ok((m.pidfd, true)),
            None => client::monitor_pidfd(&at).map(|pidfd| (pidfd, false)),
        })
        .await
        .map_err(|e| io_error(io::Error::other(e)))?;
        // (neither: no monitor)
        let (pidfd, locked) = match monitor {
            Ok(found) => found,
            Err(e) if no_monitor(&e) => return Ok(()),
            Err(e) => return Err(io_error(e)),
        };
        // (for a test: the wait begins, with the process to wait for)
        if velarx_base::trace::enabled() {
            velarx_base::trace::point(&format!("monitor wait {}", dir.display()));
        }
        let does_not_end = |_| {
            io_error(io::Error::new(
                io::ErrorKind::TimedOut,
                "the monitor of the last run does not end",
            ))
        };
        // Its process: of one that serves no file system, which ends once it
        // let go of everything, its mounts and cgroups included.
        if !locked || !dir.join(SERVES_FILE).exists() {
            return tokio::time::timeout(Duration::from_secs(20), ended(pidfd))
                .await
                .map_err(does_not_end)?
                .map_err(io_error);
        }
        // One that serves may go on to serve what something else holds: it
        // lets go of the lock, and is no monitor any more.
        tokio::time::timeout(Duration::from_secs(20), identity_released(&dir))
            .await
            .map_err(does_not_end)?
            .map_err(io_error)
    }

    /// Put the namespaces of the containers this one joins in its spec,
    /// those of their processes of now (a restarted target has another
    /// process, a pid can be reused): each process is pinned by a pidfd and
    /// checked to be its container's.  The pidfds, to check that the targets
    /// still run once the container is in their namespaces.
    pub(super) async fn join_namespaces(
        &self,
        bundle: &Path,
        config: &ContainerConfig,
    ) -> ContainerResult<Vec<(String, std::os::fd::OwnedFd)>> {
        let o = &config.options;
        let mut joined: Vec<(&str, &str)> = [
            ("pid", &o.pid_ns),
            ("ipc", &o.ipc_ns),
            ("uts", &o.uts_ns),
            ("cgroup", &o.cgroup_ns),
        ]
        .into_iter()
        .filter_map(|(kind, ns)| ns.strip_prefix("container:").map(|t| (kind, t)))
        .collect();
        // --userns container:ID (the members of a pod with a user namespace)
        if let crate::container::UsernsMode::Container(target) = &config.userns_mode {
            joined.push(("user", target));
        }
        if joined.is_empty() {
            return Ok(Vec::new());
        }
        let mut pins = Vec::new();
        let mut paths = Vec::new();
        for (kind, target) in joined {
            // (the sandbox of a pod has no process: its monitor gets the
            // namespace, see `sandbox_join`)
            if self.sandbox_config_of(target).await.is_some() {
                // (the user, IPC and UTS namespaces only: a sandbox has no
                // process, no PID namespace and no cgroup namespace)
                if matches!(kind, "pid" | "cgroup") {
                    return Err(ContainerError::InvalidArgument(format!(
                        "the sandbox of the pod {target} has no {kind} namespace to join"
                    )));
                }
                continue;
            }
            let rec = self
                .db
                .get_container(target)
                .await
                .map_err(|_| ContainerError::NotFound(target.to_string()))?;
            let pid = match (rec.state, rec.pid) {
                (RecordState::Running, Some(pid)) if pid > 0 => pid,
                _ => {
                    return Err(ContainerError::NotRunning(format!(
                        "{target} (the container joins its {kind} namespace)"
                    )))
                }
            };
            // how the root of the target was made: a bound `--rootfs`, else an overlay
            let rootfs = super::super::container::stored_config(&rec)?.rootfs;
            let mon_dir = self.mon_dir(&rec.id);
            let pidfd = tokio::task::spawn_blocking(move || {
                super::super::procpin::pin_container_process(
                    pid,
                    super::super::procpin::ContainerRoot::of(rootfs.as_ref(), &mon_dir),
                )
            })
            .await
            .map_err(|e| ContainerError::Io(io::Error::other(e)))?
            .map_err(|e| ContainerError::NotRunning(format!("{target}: {e}")))?;
            paths.push((kind, format!("/proc/{pid}/ns/{kind}")));
            pins.push((target.to_string(), pidfd));
        }
        set_namespace_paths(&bundle.join("config.json"), &paths)?;
        Ok(pins)
    }

    /// The pod whose sandbox the container of `config` joins, and the kinds
    /// of the namespaces it joins.
    async fn joined_sandbox(
        &self,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<(String, Vec<Kind>)>> {
        let joined = crate::services::container::joined_targets(config);
        let mut found: Option<String> = None;
        let mut kinds = Vec::new();
        for (kind, target) in joined {
            let Some(target) = target else {
                continue;
            };
            if self.sandbox_config_of(target).await.is_some() {
                if found.as_deref().is_some_and(|f| f != target) {
                    return Err(ContainerError::InvalidArgument(
                        "the namespaces the container joins are those of one pod's sandbox".into(),
                    ));
                }
                found = Some(target.to_string());
                kinds.push(kind);
            }
        }
        Ok(found.map(|pod| (pod, kinds)))
    }

    /// The namespaces of the sandbox of `gate` the container of `config` is
    /// in: those it joins itself ([`Self::sandbox_join`]) with those it is in
    /// through other containers.  One in namespaces of the sandbox through
    /// other containers only: its monitor holds them too, and is a holder of
    /// the sandbox once those ended; it joins nothing more.
    async fn sandbox_join_all(
        self: &Arc<Self>,
        gate: &SandboxGate,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<SandboxJoin>> {
        if !gate.direct() {
            return self.sandbox_through_others(gate.pod(), config).await;
        }
        // (after the join, which adopts the sandbox: what holds it then
        // opens what the others are in too)
        let mut join = self.sandbox_join(gate, config).await?;
        if let Some(more) = self.sandbox_through_others(gate.pod(), config).await? {
            join.net |= more.net;
            for (kind, fd) in more.others {
                if !join.others.iter().any(|(k, _)| *k == kind) {
                    join.others.push((kind, fd));
                }
            }
        }
        Ok(Some(join))
    }

    /// The namespaces of the sandbox of `pod` (network, IPC, UTS, user) the
    /// container of `config` is in through other containers, whose processes
    /// `join_namespaces` pinned: its monitor holds them as a member's does.
    /// One whose target is in another namespace of that kind (a sandbox
    /// stopped and made again since it started) is not taken.
    async fn sandbox_through_others(
        &self,
        pod: &str,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<SandboxJoin>> {
        use std::os::fd::AsFd as _;
        let joined = crate::services::container::joined_targets(config);
        let sandbox = self.sandbox(pod);
        let mut net = false;
        let mut others = Vec::new();
        for (kind, target) in joined {
            // (those it joins in the sandbox itself are `sandbox_join`'s)
            let Some(target) = target.filter(|t| *t != pod) else {
                continue;
            };
            if self.sandbox_through(kind, target).await?.as_deref() != Some(pod) {
                continue;
            }
            match kind {
                Kind::Net => {
                    net = true;
                    continue;
                }
                Kind::Ipc | Kind::Uts | Kind::User => {}
                _ => continue,
            }
            let Some(fd) = (sandbox.as_ref())
                .and_then(|s| s.others().iter().find(|(k, _)| *k == kind))
                .map(|(_, fd)| std::sync::Arc::clone(fd))
            else {
                continue;
            };
            let pid = match self.db.get_container(target).await {
                Ok(rec) => rec.pid.filter(|p| *p > 0),
                Err(_) => None,
            };
            let theirs = pid.and_then(|pid| {
                velarx_nsid::open_file(&format!("/proc/{pid}/ns/{}", kind.name())).ok()
            });
            let same = theirs.is_some_and(|t| {
                matches!(
                    (velarx_nsid::id_of(t.as_fd()), velarx_nsid::id_of(fd.as_fd())),
                    (Ok(a), Ok(b)) if a.is_same(&b)
                )
            });
            if same {
                others.push((kind, fd));
            }
        }
        Ok((net || !others.is_empty()).then(|| SandboxJoin {
            pod: pod.to_string(),
            others,
            net,
        }))
    }

    /// The lock of the sandbox whose namespaces the container of `config`
    /// joins, if it joins those of one.
    pub(in crate::services) async fn sandbox_gate_of(
        &self,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<SandboxGate>> {
        // (the namespaces it joins, itself or through other containers, are
        // those of one sandbox: refused otherwise)
        let reached = self.sandbox_reached(config).await?;
        if let Some((pod, _)) = self.joined_sandbox(config).await? {
            return Ok(Some(self.sandbox_gate(&pod).await?));
        }
        // (one that joins a container that joins it is in its namespaces
        // all the same: a stop of the sandbox comes before or finds it)
        match reached {
            Some(pod) => Ok(Some(self.sandbox_gate(&pod).await?.indirect())),
            None => Ok(None),
        }
    }

    /// The same, for a container that is made in those namespaces: refused
    /// when the pod is being removed (the removal looked for the containers
    /// that use the sandbox, under the lock, before it went on).
    pub(in crate::services) async fn sandbox_enter(
        &self,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<SandboxGate>> {
        let gate = self.sandbox_gate_of(config).await?;
        if let Some(pod) = gate.as_ref().map(SandboxGate::pod) {
            if self.sandbox_is_removed(pod).await {
                return Err(ContainerError::InvalidArgument(format!(
                    "the pod {pod}, whose namespaces the container joins, is being removed"
                )));
            }
            if self.sandbox_is_closing(pod).await {
                return Err(ContainerError::InvalidArgument(format!(
                    "the sandbox of the pod {pod}, whose namespaces the container joins, was not stopped whole: stop the pod again"
                )));
            }
        }
        Ok(gate)
    }

    /// The sandbox of `gate` as the container of `config` joins it.
    async fn sandbox_join(
        self: &Arc<Self>,
        gate: &SandboxGate,
        config: &ContainerConfig,
    ) -> ContainerResult<SandboxJoin> {
        let pod = gate.pod().to_string();
        let kinds = match self.joined_sandbox(config).await? {
            Some((joined, kinds)) if joined == pod => kinds,
            _ => {
                return Err(ContainerError::InvalidArgument(format!(
                    "the container joins no namespace of the pod {pod}"
                )))
            }
        };
        let gone = || {
            ContainerError::NotRunning(format!(
                "the sandbox of the pod {pod}, whose namespaces the container joins"
            ))
        };
        // (under its lock: only the namespaces of a start that was recorded,
        // not those a start left that the engine ended in, half set up)
        if !self.sandbox_is_up(&pod).await {
            return Err(gone());
        }
        // (the engine holds it from here on, also when a command of its own
        // process started it; one it cannot hold again, its published ports
        // taken, is torn down by the reconciliation: nothing joins it)
        self.sandbox_adopt(gate).await?;
        let sandbox = self.sandbox(&pod).ok_or_else(gone)?;
        let mut others = Vec::new();
        for kind in kinds.iter().filter(|k| **k != Kind::Net) {
            let fd = sandbox.others().iter().find(|(k, _)| k == kind);
            let not_shared = || {
                ContainerError::InvalidArgument(format!(
                    "the pod {pod} does not share its {} namespace",
                    kind.name()
                ))
            };
            others.push((*kind, fd.ok_or_else(not_shared)?.1.clone()));
        }
        Ok(SandboxJoin {
            pod,
            others,
            net: kinds.contains(&Kind::Net),
        })
    }

    /// /dev/shm of the containers of an IPC namespace, as podman shares it:
    /// a container that is `shareable` (the default, the infra container of a
    /// pod) has a tmpfs of the engine there, and the ones that join its IPC
    /// namespace (`--ipc container:ID`, the members of the pod, and the
    /// containers that join those) bind the same; those that join a container
    /// with the IPC namespace of the host bind the host's.  A target without
    /// one (`--ipc none`, or where the engine could not make it, or whose
    /// monitor is gone) leaves the member its own tmpfs.  The tmpfs is in no
    /// mount table: its monitor gets it as a descriptor (the spec binds it
    /// through that), and each monitor that binds it has a copy of its own.
    pub(super) async fn share_shm(
        &self,
        bundle: &Path,
        config: &ContainerConfig,
    ) -> ContainerResult<Option<OwnedFd>> {
        use velarx_runtime::container::spec_file::{bind_shm, unbind_shm};
        let o = &config.options;
        if user_has_dev_shm(config) {
            return Ok(None);
        }
        let spec = bundle.join("config.json");
        let shm = match o.ipc_ns.strip_prefix("container:") {
            Some(target) => {
                // (the container whose /dev/shm the target has)
                let mut owner = target.to_string();
                for _ in 0..16 {
                    let Ok(rec) = self.share_target(&owner).await else {
                        break;
                    };
                    let theirs = super::super::container::stored_config(&rec)?;
                    match theirs.options.ipc_ns.as_str() {
                        "host" => {
                            owner.clear();
                            break;
                        }
                        ns => match ns.strip_prefix("container:") {
                            Some(next) => owner = next.to_string(),
                            None => break,
                        },
                    }
                }
                if owner.is_empty() {
                    bind_shm(&spec, "/dev/shm")?;
                    return Ok(None);
                }
                match self.monitor_shm(&owner).await? {
                    Some(fd) => Some(fd),
                    None => self.sandbox_shm(&owner).await?,
                }
            }
            None if o.shm_shareable && o.ipc_ns.is_empty() => make_shm(config)?,
            None => None,
        };
        match &shm {
            Some(_) => bind_shm(&spec, velarx_nsid::HELD)?,
            // (not the descriptor of an earlier run)
            None => unbind_shm(&spec, o.shm_size.unwrap_or(64 << 20))?,
        }
        Ok(shm)
    }

    /// A copy of the /dev/shm the monitor of the container `id` holds
    /// (`HeldFd`), while it runs; else of the one that keeps the namespaces
    /// of its pod for its restore (`hold_in_monitor`), while that one lives.
    /// None when neither holds one; an error when one that serves does not
    /// answer.
    pub(in crate::services) async fn monitor_shm(&self, id: &str) -> io::Result<Option<OwnedFd>> {
        let dir = self.mon_dir(id);
        tokio::task::spawn_blocking(move || match held_shm(&dir)? {
            Some(fd) => Ok(Some(fd)),
            None => held_shm(&dir.join(HOLD_DIR)),
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Start a monitor for the container, which creates it with the
    /// runtime, set up its network, then start it.  With `attach` the
    /// monitor waits for a client to attach before it starts the container.
    /// A container that `init` created is started by its monitor.
    pub async fn start_with(self: &Arc<Self>, id: &str, attach: bool) -> ContainerResult<PathBuf> {
        self.start_as(id, attach, &StartCheck::Engine).await
    }

    /// [`Self::start_with`] for the start `check` says: a command of a user
    /// (with the digests typed on it) or the engine's own.
    pub async fn start_as(
        self: &Arc<Self>,
        id: &str,
        attach: bool,
        check: &StartCheck,
    ) -> ContainerResult<PathBuf> {
        self.start_checked(id, attach, None, check)
            .await?
            .ok_or_else(|| io_error(io::Error::other("the start was not made")))
    }

    /// [`Self::start_with`]; with `restart`, the start of the restart policy
    /// of a run that ended: nothing (`None`) when, under the lock of the
    /// start, the container was stopped by a user or started since.  Else
    /// the restart is counted before the monitor takes the count on.
    pub(super) async fn start_checked(
        self: &Arc<Self>,
        id: &str,
        attach: bool,
        restart: Option<&PolicyRestart>,
        check: &StartCheck,
    ) -> ContainerResult<Option<PathBuf>> {
        let container = self.db.get_container(id).await?;
        // A container said to run whose monitor is gone without a word (it
        // was killed, the monitor itself too) gets what the monitor would
        // have given it first: else it could never be started again.
        if container.state.is_alive() {
            self.reconcile(&container.id).await?;
        }
        // One start of a container at a time, whatever process asks: the
        // second finds the container running (or its start failed).
        let _lock = self.start_lock_held(&container.id).await?;
        let container = self.db.get_container(&container.id).await;
        velarx_lock_core::traced!(saw_start(|s| {
            s.row = Some(match &container {
                Ok(c) if c.state == RecordState::Created => velarx_lock_core::start::Row::Created,
                Ok(_) => velarx_lock_core::start::Row::Other,
                Err(_) => velarx_lock_core::start::Row::Absent,
            })
        }));
        let container = container?;
        let name = container.name.as_deref().unwrap_or(&container.id);
        if container.state == RecordState::Running {
            check.refuse_running(
                name,
                "it runs, on the file systems its monitor mounted when it started",
            )?;
            return Err(ContainerError::AlreadyRunning(id.to_string()));
        }
        // (its monitor holds it: another would take the network of the
        // container away, and wait for the first to end)
        if container.state == RecordState::Paused {
            return Err(ContainerError::InvalidState(format!(
                "container {id} must be in Created or Stopped state to be started",
                id = container.id
            )));
        }
        if let Some(restart) = restart {
            let ext = self.db.get_container_ext(&container.id).await?;
            if ext.stopped_by_user
                || !container.state.has_ended()
                || container.started_at != restart.run
            {
                return Ok(None);
            }
            let count = restart.count;
            self.update_ext(&container.id, move |e| e.restart_count = count)
                .await?;
        }
        let mut config: ContainerConfig = serde_json::from_str(&container.config)?;
        if let Some(why) = &config.user_error {
            return Err(ContainerError::not_started(why.clone()));
        }
        if config.start_error.is_some() {
            if let Err(why) = self.workdir_now(&container, &config).await? {
                return Err(ContainerError::not_started(why));
            }
            config.start_error = None;
        }
        let dir = self.mon_dir(&container.id);
        // (under the lock of the sandbox, refused once it is stopping or
        // removed; let go before the dependencies start, which may join it)
        {
            let _gate = self.sandbox_enter(&config).await?;
            if self.start_restarting(&container.id, &dir, check).await? {
                return Ok(Some(dir));
            }
        }
        self.start_dependencies(&config).await?;
        // (a stop of the sandbox it joins comes before, or once it runs:
        // never between the two; the initialized one too)
        let gate = self.sandbox_enter(&config).await?;
        if self.checkpoint_record(&container.id).restore_on_start {
            info!(
                "Restoring container {} from its staged checkpoint",
                container.id
            );
            self.restore_in_place_locked(&container.id, &Default::default(), check, gate.as_ref())
                .await?;
            return Ok(Some(dir));
        }
        info!("Starting container {}", container.id);
        if container.state == RecordState::Initialized {
            // (one initialized in the namespaces of a sandbox that was
            // stopped since, as a stop of its pod passed it, is made again
            // in those of now: its monitor keeps none of them)
            let current = match gate.as_ref().filter(|g| g.direct()) {
                Some(g) => {
                    let s = self.sandbox_join(g, &config).await?;
                    monitor_alive(&dir).is_some_and(|m| {
                        let held = self.network.records().pod_held_by(&s.pod, m.pid as i32);
                        matches!(held, Ok(true))
                    })
                }
                None => true,
            };
            if !current {
                self.stop_monitor(&container, libc::SIGKILL, Duration::ZERO)
                    .await?;
            } else if self.monitor_created(&dir).await {
                check.refuse_unchecked(
                    name,
                    "it was initialized (`container init`, or a client attached to it before its start): its monitor mounted its file systems then",
                )?;
                let pid = container.pid.unwrap_or(0);
                return self
                    .start_created(&container, dir, None, pid, attach)
                    .await
                    .map(Some);
            } else {
                warn!(
                    "The monitor of the initialized container {} is gone",
                    container.id
                );
            }
        }
        let (events, pid) = self
            .create_in_monitor(&container, &config, &dir, check, gate.as_ref())
            .await?;
        self.notify_action(&container, "init", Vec::new());
        self.start_created(&container, dir, Some(events), pid, attach)
            .await
            .map(Some)
    }

    /// How the signature policy judges the images of the container at a
    /// start, if it does: `require` by the configuration of now or by the
    /// request that made it, `check` by the request.  A container made
    /// with neither was judged at its create only.
    fn signature_judged(&self, config: &ContainerConfig) -> Option<SignatureJudging> {
        if let Some(node) =
            super::image_mount::signature_policy(&self.containers_config.image_signature)
        {
            Some(node)
        } else if config.security_opt.signature_require {
            Some(SignatureJudging::Require(
                "--security-opt signature=require",
            ))
        } else if config.security_opt.signature_check {
            Some(SignatureJudging::Check)
        } else {
            None
        }
    }

    /// A container whose signature is required (by the configuration of now
    /// or by the request that made it) starts only while its image, and
    /// every image mounted in it, has a valid signature for every name it
    /// has; one made with `signature=check` only while the signature policy
    /// of now accepts them, `reject` included.  The images judged, by the id they were read by: the chain of
    /// the start reads the same records, not the store again.
    async fn verify_image_at_start(
        &self,
        container: &ContainerRecord,
        config: &ContainerConfig,
    ) -> ContainerResult<Vec<(String, velarx_db::ImageRecord)>> {
        let mut judged = Vec::new();
        let Some(judging) = self.signature_judged(config) else {
            return Ok(judged);
        };
        // (a `--rootfs` directory is no image: nothing to judge)
        if config.rootfs.is_none() {
            let (image, tags, staged) = self.image_service.get_for_run(&container.image_id).await?;
            match &staged {
                Some(pull) => {
                    self.image_service
                        .verify_staged(&config.image, pull, judging)
                        .await?
                }
                None => {
                    self.image_service
                        .verify_stored(&config.image, &image, &tags, judging)
                        .await?
                }
            }
            say_signature(String::new, judging, &image);
            judged.push((container.image_id.clone(), image));
        }
        // the images mounted in it (`--mount type=image`), by the id the
        // create resolved
        for (m, i) in config
            .mounts
            .iter()
            .filter_map(|m| Some((m, m.image.as_ref()?)))
        {
            let (image, tags) = self.image_service.get_with_tags(&i.image).await?;
            self.image_service
                .verify_stored(&i.image, &image, &tags, judging)
                .await?;
            say_signature(|| format!("image mount {}: ", m.target), judging, &image);
            judged.push((i.image.clone(), image));
        }
        Ok(judged)
    }

    /// The image `id` as the signature check of the start read it
    /// (`judged`), else from the store.
    async fn image_of_start(
        &self,
        judged: &[(String, velarx_db::ImageRecord)],
        id: &str,
    ) -> ContainerResult<velarx_db::ImageRecord> {
        match judged.iter().find(|(i, _)| i == id) {
            Some((_, image)) => Ok(image.clone()),
            None => Ok(self.image_service.get_for_run(id).await?.0),
        }
    }

    /// The root file system and the images mounted in the container for this
    /// start of the monitor, asked of the driver in one call
    /// ([`velarx_graph::ContainerRoots::roots`]: the only source of mount
    /// descriptors), and the descriptors to pass.  The monitor uses a
    /// descriptor once, so every start asks the driver again: a start after a
    /// stop, a restore, an engine that was restarted (it has only the plan
    /// files of the bundle).
    ///
    /// The root is asked for when its plan is a mount of the driver
    /// (`RootfsPlan::MountFd`: the descriptor); never for a `--rootfs`.
    /// **The image mounts are always asked for**, whatever the root is
    /// (`--rootfs` or a directory root as well as a mount): each plan file of
    /// `imagevol` is written again from the answer, so the monitor never reads
    /// one of an earlier start.
    async fn fresh_mounts(
        self: &Arc<Self>,
        start: &mut MonitorStart<'_>,
        judged: &[(String, velarx_db::ImageRecord)],
        monitor: &mut MonitorConfig,
    ) -> ContainerResult<Vec<Arc<OwnedFd>>> {
        use velarx_graph::Purpose;
        let (container, config) = (start.container, start.config);
        let bundle = self.bundle_dir(&container.id);
        let image_mounts: Vec<_> = config
            .mounts
            .iter()
            .filter_map(|m| m.image.as_ref())
            .enumerate()
            .collect();
        let Some(needs) = root_fd::needs(&bundle, config.rootfs.is_none(), image_mounts.len())?
        else {
            return Ok(Vec::new());
        };
        let ask_root = needs.expects_fd;
        // the images and their layers, the image of the root first
        let mut images = Vec::new();
        if ask_root {
            let (record, _, _) = self.image_service.get_for_run(&container.image_id).await?;
            let layers = self.image_layers(&record).await?;
            images.push((record, layers));
        }
        for (_, mounted) in &image_mounts {
            let record = self.image_of_start(judged, &mounted.image).await?;
            let layers = self.image_layers(&record).await?;
            images.push((record, layers));
        }
        let own_ns = !config.uid_mappings.is_empty();
        let mapping = own_ns.then(|| self.translation(&config.uid_mappings, &config.gid_mappings));
        // the digests each image accepts, when they are enforced (by name,
        // or by default: the monitor was told, by `enforce`)
        let enforcing = match self.digests_enforced(config) {
            Some(_) => self
                .image_service
                .enforcing(config.security_opt.verity_enforce),
            None if monitor.image.as_ref().is_some_and(|i| i.enforce) => Enforcing::Record,
            None => Enforcing::No,
        };
        let accepted: Vec<Option<Vec<Vec<String>>>> = if enforcing != Enforcing::No {
            let mut lists = Vec::with_capacity(images.len());
            for (record, layers) in &images {
                lists.push(Some(
                    self.image_service
                        .start_digests(record, layers, enforcing)?,
                ));
            }
            lists
        } else {
            images.iter().map(|_| None).collect()
        };
        let label = mount_label(config);
        let writable = self.writable(&container.id);
        let translate = self.translation(&config.uid_mappings, &config.gid_mappings);
        let ask = MountAsk {
            container: &writable,
            mapping: mapping.as_ref(),
            translate: Some(&translate),
            idmap_mount: root_fd::may_idmap_mounts(own_ns),
            label: label.as_deref(),
            volatile: config.throw_away(),
        };
        // the chain of trust of each image, from where the engine's checks
        // left it (the links of the layers are said from the driver's answer)
        let image_config = monitor.image.as_ref();
        let chains: Vec<Option<Chain>> = ask_root
            .then(|| (String::new(), image_config.and_then(|i| i.chain.as_ref())))
            .into_iter()
            .chain(image_mounts.iter().map(|(n, _)| {
                let volume = image_config.and_then(|i| i.image_mounts.get(*n));
                (
                    format!(
                        "image mount {}: ",
                        volume.map_or(String::new(), |v| v.destination.clone())
                    ),
                    volume.and_then(|v| v.chain.as_ref()),
                )
            }))
            .map(|(scope, plan)| {
                plan.map(|p| Chain::resume(&scope, p.total, p.done, &p.trail, &p.layers))
            })
            .collect();
        let mut images = images
            .iter()
            .zip(&accepted)
            .map(|(img, acc)| (img, acc.as_deref()));
        let root = ask_root.then(|| {
            let (img, acc) = images.next().expect("the root's image");
            ask.mount(Purpose::Root, img, acc)
        });
        let volumes: Vec<_> = image_mounts
            .iter()
            .zip(images)
            .map(|((n, _), (img, acc))| ask.mount(Purpose::Volume { index: *n as u32 }, img, acc))
            .collect();
        let driver = self.image_service.storage();
        let mut asked =
            root_fd::ask_mounts(&**driver, root.map(|r| (r, ask_root)), volumes, &chains)?;
        // (a command that is the monitor of its container, `run --no-monitor`,
        // returns when the container ends: a process of its own serves each
        // of its mounts, as every mount that has no monitor, which
        // `Asked::stack` starts)
        let is_monitor = config.no_monitor
            && self
                .supervision
                .in_process
                .as_ref()
                .is_some_and(|h| h.waits());
        let jobs = match is_monitor {
            true => Vec::new(),
            false => asked.take_waiting(),
        };
        if !jobs.is_empty() {
            self.serve_mounts(start, monitor, jobs).await?;
        }
        let accepted = match asked.stack(&**driver, &bundle, &writable, &chains) {
            Ok(accepted) => accepted,
            Err(e) => {
                if let Some(EarlyMonitor { launched, sock }) = start.early.take() {
                    drop(launched);
                    self.gave_up(start.dir, sock).await;
                }
                return Err(e);
            }
        };
        if let Some(image) = monitor.image.as_mut() {
            say_enforced(image, &accepted, &mut chains.into_iter());
        }
        Ok(accepted.fds)
    }

    /// Create the container with the runtime, in a monitor that waits to
    /// start it (podman's init): the state is `initialized`.  Only a
    /// container that is not running nor created can be.
    pub async fn init(self: &Arc<Self>, id: &str) -> ContainerResult<()> {
        self.init_with(id, true).await
    }

    /// `init`, with the event of it (`announce`) or without: a container
    /// that a client attaches to before it starts is made in the runtime so
    /// that its monitor is there, which is no event of podman's.
    pub async fn init_with(self: &Arc<Self>, id: &str, announce: bool) -> ContainerResult<()> {
        let container = self.db.get_container(id).await?;
        // (a start, a removal or another init of it in the meantime)
        let _lock = self.start_lock(&container.id).await?;
        let container = self.db.get_container(&container.id).await?;
        if !(container.state == RecordState::Created || container.state.has_ended()) {
            return Err(ContainerError::InvalidArgument(format!(
                "container {} has already been created in runtime",
                container.id
            )));
        }
        let config: ContainerConfig = serde_json::from_str(&container.config)?;
        let dir = self.mon_dir(&container.id);
        // (held until it is initialized: a stop of the sandbox comes
        // before, or finds its monitor recorded)
        let gate = self.sandbox_enter(&config).await?;
        info!("Initializing container {}", container.id);
        let (events, pid) = self
            .create_in_monitor(
                &container,
                &config,
                &dir,
                &StartCheck::Engine,
                gate.as_ref(),
            )
            .await?;
        if let Err(e) = self
            .db
            .update_container_state(
                &container.id,
                container.seen(),
                velarx_db::StateChange {
                    pid: Some(pid),
                    ..velarx_db::StateChange::to(RecordState::Initialized)
                },
            )
            .await
        {
            let quit_dir = dir.clone();
            let _ = tokio::task::spawn_blocking(move || client::quit(&quit_dir)).await;
            self.release_network(&container).await;
            return Err(e.into());
        }
        self.observe_started(&container.id, events);
        if announce {
            self.notify_action(&container, "init", Vec::new());
        }
        Ok(())
    }

    /// Keep the namespaces of the pod of the container `id`, which is
    /// restored when it starts, with a monitor that runs no container.  It
    /// has a run directory of its own below the container's, so the monitor
    /// of the restore starts while it lives.  `_start`: the start lock of
    /// the container, which the caller holds from before it changes the
    /// files of the container to after the staging is recorded or undone (a
    /// start finds it staged whole, or not at all).  The lock of the
    /// sandbox, which the caller holds until the staging is recorded: a stop
    /// of the sandbox comes before, or ends this monitor.
    pub(in crate::services) async fn hold_in_monitor(
        self: &Arc<Self>,
        id: &str,
        _start: &StartLock,
    ) -> ContainerResult<Option<SandboxGate>> {
        let container = self.db.get_container(id).await?;
        if container.state != RecordState::Created {
            return Ok(None);
        }
        let config: ContainerConfig = serde_json::from_str(&container.config)?;
        let Some(gate) = self.sandbox_enter(&config).await? else {
            return Ok(None);
        };
        // (those it is in through other containers too, as a start holds
        // them: the staging keeps the sandbox once those ended)
        let Some(sandbox) = self.sandbox_join_all(&gate, &config).await? else {
            return Ok(Some(gate));
        };
        // (one that keeps the namespaces of the sandbox of now stays: none
        // is ended before another holds them, which an engine that ends in
        // between would leave with nothing to keep the sandbox)
        let at = self.mon_dir(id).join(HOLD_DIR);
        let held = tokio::task::spawn_blocking(move || monitor_alive(&at).map(|m| m.pid)).await;
        if let Ok(Some(pid)) = held {
            if (self.network.records())
                .pod_held_by(&sandbox.pod, pid as i32)
                .unwrap_or(false)
            {
                return Ok(Some(gate));
            }
        }
        // (the /dev/shm of the sandbox too, which a member in its IPC
        // namespace has, itself or through another: the monitor of the
        // restore takes it from this one, `monitor_shm`)
        let shm = match sandbox.others.iter().any(|(k, _)| *k == Kind::Ipc) {
            true => self.sandbox_shm(&sandbox.pod).await?.map(Arc::new),
            false => None,
        };
        self.end_holding_monitor(id).await;
        // (what it made is ended when it did not come up)
        let made = async {
            let dir = self.mon_dir(id).join(HOLD_DIR);
            std::fs::create_dir_all(&dir)?;
            // (the network namespace of the sandbox when the container is in
            // it, itself or through another; one of its own is set up by the
            // restore, not here)
            let netns = match sandbox.net {
                true => self.network.live_netns(&sandbox.pod).await,
                false => None,
            };
            let mut mc = self.monitor_config(&container, &config)?;
            // (it has no container: nothing of one is its own)
            mc.hold = true;
            mc.leave_parent = false;
            mc.image = None;
            mc.log.driver = crate::monitor::config::LogDriver::None;
            mc.pid_file = None;
            mc.monitor_pid_file = None;
            let start = MonitorStart {
                container: &container,
                config: &config,
                dir: &dir,
                netns: netns.as_ref(),
                pod_ns: &sandbox.others,
                shm: shm.as_ref(),
                restore: None,
                early: None,
            };
            let mut launched = self
                .launch_monitor(&start, &mut mc, Vec::new(), None)
                .await?;
            let answer = tokio::time::timeout(
                CREATE_TIMEOUT,
                launched
                    .daemon_end
                    .next::<velarx_wire::monitor::iface::Subscribed>(),
            )
            .await;
            let (Ok(Ok(Some(_))), Some(monitor)) = (answer, launched.monitor_pid) else {
                return Err(io_error(io::Error::other(
                    "the monitor that keeps the namespaces of the pod did not start",
                )));
            };
            let netns_number = netns.as_ref().map(|_| launched.netns_number);
            let fds = sandbox.numbers(netns_number, &launched.pod_ns_numbers);
            self.sandbox_holds(&sandbox.pod, monitor as i32, &fds);
            Ok::<(), ContainerError>(())
        }
        .await;
        if made.is_err() {
            self.end_holding_monitor(id).await;
        }
        made.map(|()| Some(gate))
    }

    /// End the monitor that keeps the namespaces of a pod for the container
    /// `id` (`hold_in_monitor`), if there is one.
    pub(in crate::services) async fn end_holding_monitor(&self, id: &str) {
        if let Err(e) = self.try_end_holding_monitor(id).await {
            warn!("Cannot end the monitor that keeps the namespaces: {e}");
        }
    }

    /// [`Self::end_holding_monitor`], an error when the monitor may still
    /// run: its run directory stays then.
    pub(in crate::services) async fn try_end_holding_monitor(
        &self,
        id: &str,
    ) -> ContainerResult<()> {
        let dir = self.mon_dir(id).join(HOLD_DIR);
        if !dir.exists() {
            return Ok(());
        }
        let at = dir.clone();
        let _ = tokio::task::spawn_blocking(move || client::quit(&at)).await;
        self.wait_monitor_gone(&dir).await?;
        if let Err(e) = velarx_runtime::settle::remove::remove_tree(&dir) {
            warn!("Cannot remove {}: {e}", dir.display());
        }
        Ok(())
    }

    /// A restored container was left running by an engine that did not get
    /// to end the monitor that kept the namespaces for it: record the one
    /// it runs under as their holder, then end that monitor.
    pub(super) async fn retire_holding_monitor(self: &Arc<Self>, container: &ContainerRecord) {
        let dir = self.mon_dir(&container.id);
        if !dir.join(HOLD_DIR).exists() {
            return;
        }
        let Ok(config) = serde_json::from_str::<ContainerConfig>(&container.config) else {
            return;
        };
        // (the start lock before the lock of the sandbox, as a start takes
        // them: a restore staged meanwhile is seen whole or not at all)
        let _start = match self.start_lock(&container.id).await {
            Ok(lock) => lock,
            Err(e) => {
                warn!(
                    "The monitor that keeps the namespaces for {} stays: {e}",
                    container.id
                );
                return;
            }
        };
        // (the sandbox it joins itself is adopted by the join)
        let gate = match self.sandbox_gate_of(&config).await {
            Ok(Some(gate)) if gate.direct() => {
                (self.sandbox_join(&gate, &config).await).map(|_| Some(gate))
            }
            other => other,
        };
        // (the monitor it runs under now, under the lock of the sandbox: a
        // command that held it may have ended or replaced both)
        if !dir.join(HOLD_DIR).exists() {
            return;
        }
        let at = dir.clone();
        let records = self.network.records().clone();
        let pod = match &gate {
            Ok(Some(g)) => Some(g.pod().to_string()),
            _ => None,
        };
        let monitor = tokio::task::spawn_blocking(move || {
            let Some(m) = monitor_alive(&at) else {
                return Ok(None);
            };
            match pod {
                Some(pod) => Ok(Some((m.pid, pod_ns_held_by(&records, &pod, m.pid)?))),
                None => Ok(Some((m.pid, Vec::new()))),
            }
        })
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e)));
        // (a complete staging is a new restore, which keeps it)
        let staged = self.checkpoint_record(&container.id);
        let staged = staged.restore_on_start && staged.checkpointed && staged.path.is_some();
        match (gate, monitor) {
            (Ok(Some(gate)), Ok(Some((pid, fds)))) if !fds.is_empty() => {
                self.sandbox_holds(gate.pod(), pid as i32, &fds);
                self.end_holding_monitor(&container.id).await;
            }
            // (no sandbox is left: nothing to keep)
            (Ok(None), _) => self.end_holding_monitor(&container.id).await,
            // (the restored one ended: nothing of it to keep, unless a
            // restore was staged since)
            (Ok(Some(_)), Ok(None)) if !staged => self.end_holding_monitor(&container.id).await,
            _ => warn!(
                "The monitor that keeps the namespaces for {} stays",
                container.id
            ),
        }
    }

    /// End the monitor that keeps the namespaces for the container `id`,
    /// never started, when no restore is staged in it: an engine that ended
    /// while it staged one left it (`stage_restore`, under the start lock,
    /// as this looks).
    pub(super) async fn end_unstaged_holder(&self, id: &str) -> ContainerResult<()> {
        if !self.mon_dir(id).join(HOLD_DIR).exists() {
            return Ok(());
        }
        let _start = self.start_lock(id).await?;
        let created = match self.db.get_container(id).await {
            Ok(c) => c.state == RecordState::Created,
            Err(velarx_types::DbError::NotFound(_)) => false,
            Err(e) => return Err(e.into()),
        };
        // (a staging that ended half way leaves the flag, and no images: the
        // flag stays, the monitor does not)
        let staged = self.checkpoint_record(id);
        if created && !(staged.restore_on_start && staged.checkpointed && staged.path.is_some()) {
            self.end_holding_monitor(id).await;
        }
        Ok(())
    }

    /// Whether the monitor in `dir` holds a container it did not start.
    pub(super) async fn monitor_created(&self, dir: &Path) -> bool {
        let dir = dir.to_path_buf();
        matches!(
            tokio::task::spawn_blocking(move || client::status(&dir)).await,
            Ok(Ok(s)) if s.state == velarx_wire::monitor::proto::RunState::Created
        )
    }

    /// Spawn the monitor of the container, which creates it with the
    /// runtime, and set up its network: the events of the monitor and the
    /// pid of the container.
    pub(super) async fn create_in_monitor(
        self: &Arc<Self>,
        container: &velarx_db::ContainerRecord,
        config: &ContainerConfig,
        dir: &Path,
        check: &StartCheck,
        gate: Option<&SandboxGate>,
    ) -> ContainerResult<(MonitorConn, i32)> {
        match self
            .create_in_monitor_with(container, config, dir, None, check, gate)
            .await
        {
            // (the monitor could not make the root file system: when an
            // image of its plan is gone, the layer is marked incomplete and
            // the error says to pull the image again; the failure path only)
            Err(e) => Err(self.damaged_root(container, config).await.unwrap_or(e)),
            ok => {
                velarx_lock_core::traced!(did_start(velarx_lock_core::start::Op::MakeMonitor));
                ok
            }
        }
    }

    /// After a start that failed: the error of a root the driver mounts
    /// whose layer lost its EROFS image, if there is one.
    async fn damaged_root(
        &self,
        container: &ContainerRecord,
        config: &ContainerConfig,
    ) -> Option<ContainerError> {
        use velarx_fuse::plan::RootfsPlan;
        let bundle = self.bundle_dir(&container.id);
        if config.rootfs.is_some() {
            return None;
        }
        // (a mount the driver makes names no image: the images of the
        // layers are looked at, the driver's quick check)
        if !matches!(
            velarx_fuse::plan::read(&bundle, ""),
            Ok(Some(RootfsPlan::MountFd(_)))
        ) {
            return None;
        }
        let (record, _, _) = self
            .image_service
            .get_for_run(&container.image_id)
            .await
            .ok()?;
        let layers = self.image_layers(&record).await.ok()?;
        self.image_service
            .find_damage(&record, &layers)
            .await
            .map(Into::into)
    }

    /// After a create that failed with a storage error: the error of the
    /// image `name` when a layer of it lost its EROFS image.
    pub(in crate::services) async fn damaged_image(&self, name: &str) -> Option<ContainerError> {
        let record = self.image_service.get(name).await.ok()?;
        let layers = self.image_layers(&record).await.ok()?;
        self.image_service
            .find_damage(&record, &layers)
            .await
            .map(Into::into)
    }

    /// The same; with `restore` the monitor restores the checkpoint instead
    /// of creating the container, which then runs (its network is the one
    /// CRIU restored).  `gate`: the lock of the sandbox the container joins
    /// ([`Self::sandbox_enter`]), held by the caller until the state of the
    /// container is written.
    pub(in crate::services) async fn create_in_monitor_with(
        self: &Arc<Self>,
        container: &velarx_db::ContainerRecord,
        config: &ContainerConfig,
        dir: &Path,
        restore: Option<velarx_wire::monitor::client::Restore>,
        check: &StartCheck,
        gate: Option<&SandboxGate>,
    ) -> ContainerResult<(MonitorConn, i32)> {
        let judged = self.verify_image_at_start(container, config).await?;
        let bundle_path = self.bundle_dir(&container.id);
        self.chown_mounts_again(config).await?;
        self.relabel_mounts(config, &bundle_path, true).await?;
        if !bundle_path.join("config.json").exists() {
            return Err(ContainerError::NotFound(format!(
                "the bundle of {}",
                container.id
            )));
        }

        if config.security_opt.apparmor_profile.as_deref()
            == Some(crate::container::apparmor::DEFAULT_PROFILE)
        {
            tokio::task::spawn_blocking(crate::container::apparmor::ensure_default_loaded)
                .await
                .map_err(|e| ContainerError::Io(io::Error::other(e)))?
                .map_err(|e| ContainerError::Runtime(crate::container::RuntimeError::Runtime(e)))?;
        }

        // The namespaces of other containers (`--pid container:ID`...), as
        // they are now: their processes stay pinned until the container
        // exists in them.
        let notifier = self.prepare_notifier(&container.id, &bundle_path, config)?;
        let pins = self.join_namespaces(&bundle_path, config).await?;
        let sandbox = match gate {
            Some(g) => self.sandbox_join_all(g, config).await?,
            None if self.joined_sandbox(config).await?.is_some() => {
                return Err(io_error(io::Error::other(
                    "a container joins the namespaces of a sandbox without its lock",
                )))
            }
            None => None,
        };
        let shm = self.share_shm(&bundle_path, config).await?.map(Arc::new);

        // The network namespace of a container the engine sets the network
        // up for is made (a shareable one from the pool or new, or the one of
        // pasta, bridge networks, CNI) before the runtime creates the
        // container in it: this engine holds its descriptor, the monitor
        // inherits it, and the spec joins it as `/proc/PID/fd/N` of the
        // monitor.  `container:ID` joins what the target has now (its
        // descriptor, opened), `ns:PATH` the file.
        // Whatever fails from here until the container exists gives the
        // network set up back (the namespace, the pasta of it).
        let network: ContainerResult<Option<velarx_netkernel::netns::Netns>> = async {
            // (a holder of the rootless network namespace started for a
            // container without cgroups stays in the caller's cgroup)
            let made = crate::network::rootless_netns::in_caller_cgroup(
                config.cgroups == CgroupsMode::Disabled,
                self.network.before_create(
                    &container.id,
                    &config.network_mode,
                    config.uid_mappings.is_empty(),
                ),
            )
            .await
            .map_err(|e| ContainerError::network_failed(e, None))?;
            if let Some(ip) = made.address {
                self.update_hosts_address(&bundle_path, &config.hostname, &ip.to_string())
                    .await;
            }
            Ok(made.netns)
        }
        .await;
        let netns = match network {
            Ok(netns) => netns,
            Err(e) => {
                self.release_network(container).await;
                return Err(e);
            }
        };

        // Whatever fails until the container exists gives the network
        // `prepare` set up back.
        // (a name of the member in the /etc/hosts it shares goes again when
        // the start fails)
        let shared = self.shared_hosts(container, config).await;
        let created: ContainerResult<(MonitorConn, i32)> = async {
            std::fs::create_dir_all(dir)?;
            self.wait_monitor_gone(dir).await?;
            let mut mc = self.monitor_config(container, config)?;
            let plan = self.settle_plan(container, config).await;
            if let Some(shared) = shared.clone() {
                let id = container.id.clone();
                // (the lock of the file is waited for a while: not on a
                // thread of the runtime)
                match tokio::task::spawn_blocking(move || shared.join()).await {
                    Ok(Err(e)) => warn!("Cannot add {id} to the shared /etc/hosts: {e}"),
                    Err(e) => warn!("Cannot add {id} to the shared /etc/hosts: {e}"),
                    Ok(Ok(())) => {}
                }
            }
            mc.settle = Some(plan);
            mc.seccomp_notifier = notifier;
            // the chain of trust first: a refusal names the image (or the
            // `--mount`) it is about, and nothing is mounted for it
            self.verify_start_chain(container, config, &mut mc, check, &judged)
                .await?;
            // the root file system and the image mounts: the driver's answer
            // for this start, and the descriptors of the mounts (the monitor
            // uses each once).  Where the monitor serves a mount by FUSE, it is
            // started before the overlays are made (they read the mounts).
            let mut start = MonitorStart {
                container,
                config,
                dir,
                netns: netns.as_ref(),
                pod_ns: sandbox.as_ref().map_or(&[], |s| &s.others),
                shm: shm.as_ref(),
                restore: restore.as_ref(),
                early: None,
            };
            let rootfs_fds = self.fresh_mounts(&mut start, &judged, &mut mc).await?;
            // (the monitor of an earlier run said which descriptor of its own
            // it kept the network namespace as)
            let _ = std::fs::remove_file(dir.join(velarx_wire::monitor::proto::NETNS_FD_FILE));
            let _ = std::fs::remove_file(dir.join(velarx_wire::monitor::proto::HELD_FDS_FILE));
            let launched = match start.early.take() {
                Some(early) => self.hand_over(&start, &mc, early, &rootfs_fds).await?,
                None => {
                    self.launch_monitor(&start, &mut mc, rootfs_fds, None)
                        .await?
                }
            };
            let Launched {
                daemon_end,
                monitor_pid,
                own_monitor,
                netns_number,
                pod_ns_numbers,
                moved,
                scope_dirs,
                chain_from,
            } = launched;
            let netns_number = netns.as_ref().map(|_| netns_number);

            // The monitor holds the namespace of the container: it is a
            // holder of it, and a pasta starts on the monitor's descriptor
            // while the runtime creates the container.  A monitor that
            // leaves its parent (a unit's) has its pid for good only once
            // it created the container: it is known after that.
            // (one that runs in the process of the command says which
            // descriptors it has once it started: below)
            if let (Some(monitor), false, true) = (monitor_pid, mc.leave_parent, own_monitor) {
                self.network
                    .monitor_started(&container.id, monitor as i32, netns_number, own_monitor)
                    .await
                    .map_err(|e| ContainerError::Io(io::Error::other(e.to_string())))?;
                if let Some(s) = &sandbox {
                    let fds = s.numbers(netns_number, &pod_ns_numbers);
                    self.sandbox_holds(&s.pod, monitor as i32, &fds);
                }
            }
            let mut events = daemon_end;
            velarx_base::trace::point("start monitor spawned");
            let first = tokio::time::timeout(
                CREATE_TIMEOUT,
                events.next::<velarx_wire::monitor::iface::Subscribed>(),
            )
            .await
            .map_err(|_| {
                io_error(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the monitor did not answer",
                ))
            })?;
            velarx_base::trace::point("start created");
            // (the monitor mounted the image, or failed to: what it checked)
            if let Some(from) = chain_from {
                repeat_chain_lines(dir, from);
            }
            if let Some(moved) = moved {
                let _ = moved.await;
            }
            let status = match first {
                Ok(Some(r)) => r.parameters.status,
                Ok(None) => {
                    // (what it leaves is gone when the command returns)
                    drop(events);
                    let _ = self.wait_monitor_gone(dir).await;
                    return Err(io_error(io::Error::other(
                        "the monitor ended before it created the container",
                    )));
                }
                Err(e) => {
                    let why = match client::monitor_error(&e) {
                        Some(client::MonitorError::Remote { reason, .. }) => reason.clone(),
                        _ => e.to_string(),
                    };
                    // (the monitor that refused cleans up and ends: nothing
                    // of it is left when the command returns)
                    drop(events);
                    let _ = self.wait_monitor_gone(dir).await;
                    let name = self.runtime_for(config).name();
                    return Err(ContainerError::Runtime(crate::container::not_started_for(
                        &name, &why,
                    )));
                }
            };
            let pid = status.as_ref().and_then(|s| s.pid).unwrap_or(0);
            // (the monitor that left its parent wrote its own pid before it
            // answered; one whose runtime made the network namespace says
            // which descriptor it keeps it as)
            let made_fd =
                std::fs::read_to_string(dir.join(velarx_wire::monitor::proto::NETNS_FD_FILE))
                    .ok()
                    .and_then(|n| n.trim().parse::<i32>().ok());
            let mut netns_number = netns_number;
            let mut pod_ns_numbers = pod_ns_numbers;
            if !own_monitor {
                let held: Option<(Option<i32>, Vec<i32>)> =
                    std::fs::read(dir.join(velarx_wire::monitor::proto::HELD_FDS_FILE))
                        .ok()
                        .and_then(|j| serde_json::from_slice(&j).ok());
                if let Some((netns, pod_ns)) = held {
                    netns_number = netns;
                    pod_ns_numbers = pod_ns;
                }
            }
            if mc.leave_parent || made_fd.is_some() || !own_monitor {
                let written = std::fs::read_to_string(dir.join(MONITOR_PID_FILE))
                    .ok()
                    .and_then(|p| p.trim().parse().ok());
                let spawned = monitor_pid.filter(|_| !mc.leave_parent).map(|p| p as i32);
                if let Some(monitor) = spawned.or(written) {
                    self.network
                        .monitor_started(&container.id, monitor, netns_number.or(made_fd), false)
                        .await
                        .map_err(|e| ContainerError::Io(io::Error::other(e.to_string())))?;
                    if let Some(s) = &sandbox {
                        let fds = s.numbers(netns_number, &pod_ns_numbers);
                        self.sandbox_holds(&s.pod, monitor, &fds);
                    }
                }
            }
            // a target that exited may have left its pid to another process
            for (target, pidfd) in &pins {
                if !super::super::procpin::pidfd_alive(pidfd).unwrap_or(false) {
                    let quit_dir = dir.to_path_buf();
                    let _ = tokio::task::spawn_blocking(move || client::quit(&quit_dir)).await;
                    return Err(ContainerError::NotRunning(format!(
                        "{target}, whose namespaces the container joins, exited"
                    )));
                }
            }
            // (the container is made: the holder of its scope ends)
            drop(scope_dirs);
            Ok((events, pid))
        }
        .await;
        let (events, pid) = match created {
            Ok(v) => v,
            Err(e) => {
                self.leave_shared_hosts(container, shared).await;
                self.release_network(container).await;
                return Err(e);
            }
        };

        // The network between the creation and the start.
        tracing::trace!("Container networks: {:?}, pid: {}", config.networks, pid);
        if pid > 0 && !super::super::container::config_has_network_mode(config, &NetworkMode::Host)
        {
            velarx_base::trace::point("start network");
            let networked = crate::network::rootless_netns::in_caller_cgroup(
                config.cgroups == CgroupsMode::Disabled,
                self.setup_container_network(&container.id, pid, config),
            )
            .await;
            velarx_base::trace::point("start network set up");
            if let Err(e) = networked {
                // No container without the network it asked for: the
                // monitor deletes the created container and exits.
                let quit_dir = dir.to_path_buf();
                let _ = tokio::task::spawn_blocking(move || client::quit(&quit_dir)).await;
                self.leave_shared_hosts(container, shared).await;
                self.release_network(container).await;
                return Err(e);
            }
        }

        self.update_ext(&container.id, move |e| {
            e.oom_killed = false;
            e.timed_out = false;
            e.health = None;
            e.stopped_by_user = false;
        })
        .await?;

        Ok((events, pid))
    }

    /// Start the monitor of a start, with the mounts `rootfs_fds`; with
    /// `fs_socket` it serves first what the engine asks on the other end, and
    /// reads its configuration when it is written ([`Self::hand_over`]).
    async fn launch_monitor(
        self: &Arc<Self>,
        start: &MonitorStart<'_>,
        mc: &mut MonitorConfig,
        rootfs_fds: Vec<Arc<OwnedFd>>,
        fs_socket: Option<OwnedFd>,
    ) -> ContainerResult<Launched> {
        let &MonitorStart {
            container,
            config,
            dir,
            ..
        } = start;
        let health_log_dir = open_health_log_dir(config).map(Arc::new);
        // (a rootless engine: the namespace of the bridge networks, which
        // the monitor holds; the published ports it holds)
        let mut for_monitor = self.network.for_monitor(&container.id).await?;
        // (one in the network of a sandbox holds that of its bridges, as an
        // infra container does: the namespace outlives a killed holder
        // process while a monitor holds it)
        // (one that is in it through other containers, too)
        if let NetworkMode::Container(target) = &config.network_mode {
            if for_monitor.bridge_netns.is_none() {
                if let Some(pod) = self.sandbox_through(Kind::Net, target).await? {
                    for_monitor.bridge_netns = self.network.bridge_netns_for(&pod).await?;
                }
            }
        }
        let bridge_netns = for_monitor.bridge_netns.map(Arc::new);
        let netns = start.netns;
        mc.pod_ns = start
            .pod_ns
            .iter()
            .map(|(kind, _)| kind.name().to_string())
            .collect();
        mc.fds = velarx_base::spawn::InheritedFds::layout(
            self.supervision.listen_fds.len(),
            rootfs_fds.len(),
            netns.is_some(),
            health_log_dir.is_some(),
            bridge_netns.is_some(),
            start.pod_ns.len(),
            start.shm.is_some(),
        );
        // (where the monitor has the namespace: after the descriptors
        // for the container and the mounts, from 4)
        let netns_number = mc.fds.netns.unwrap_or_default();
        mc.restart.count = self
            .db
            .get_container_ext(&container.id)
            .await?
            .restart_count;
        mc.hold_ports = for_monitor.hold_ports;
        if let Some(parent) = mc.log.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // (the monitor's lines of the chain follow those of the log of
        // a start before this one)
        let chain_from =
            (mc.image.as_ref().is_some_and(|i| i.debug && i.enforce)).then(|| monitor_log_len(dir));
        // The cgroups the monitor removes at its end: in its
        // configuration, which it reads once (a container its monitor
        // removes, `--rm`, has no engine that removes them after it).
        let server_cgroup = self.server_monitor_cgroup(config);
        // (the cgroup of a pod whose sandbox the engine holds stays with the
        // sandbox, not with its last member: what it used is counted on)
        let held_pod = match server_cgroup
            .as_ref()
            .and_then(|(cm, path)| cm.pod_of(path))
        {
            Some(pod) => self.sandbox_config_of(&pod).await.is_some(),
            None => false,
        };
        if let (Some((cm, path)), Some(s)) = (&server_cgroup, mc.settle.as_mut()) {
            s.cgroup = cm.plan_of(path).map(|mut plan| {
                if held_pod {
                    plan.pod_dir = None;
                }
                plan
            });
        }
        if fs_socket.is_none() {
            self.write_monitor_config(start, mc)?;
        }
        // (what the next command waits for at its end: `wait_monitor_gone`)
        match (fs_socket.is_some(), dir.join(SERVES_FILE)) {
            (true, serves) => std::fs::write(serves, b"")?,
            (false, serves) => match std::fs::remove_file(serves) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(io_error(e)),
                _ => {}
            },
        }

        // The caller's cgroup is split just before the monitor starts in it
        // (after the chain of trust and the mounts): a command that failed
        // before moves nothing.  A monitor that serves the mounts starts
        // before they are made, and moves later (`hand_over`).
        if fs_socket.is_none() {
            self.split_callers_cgroup()?;
        }
        // The monitor takes no service manager from the server, and the
        // output of a container is the caller's only where there is one.
        // (on the reserved CPUs: never on those of a container)
        let cpus = self
            .monitor_cpus(config)
            .map(|c| velarx_base::spawn::cpu_set(&c))
            .transpose()
            .map_err(io_error)?;
        let opts = velarx_base::spawn::SpawnOptions {
            cpus,
            notify_socket: self.supervision.notify_socket.clone(),
            preserve_fds: self.supervision.listen_fds.clone(),
            env: crate::userns::rootless::marker_env(),
            rootfs_fds,
            netns: netns.map(|n| n.shared()),
            pod_ns: start.pod_ns.iter().map(|(_, fd)| fd.clone()).collect(),
            shm: start.shm.cloned(),
            fs_socket: fs_socket.map(Arc::new),
            health_log_dir,
            bridge_netns,
            stdio: if mc.log.driver == crate::monitor::config::LogDriver::Passthrough {
                warn_withheld_output(config);
                velarx_base::spawn::StdioPolicy::Inherit
            } else {
                Default::default()
            },
            ..Default::default()
        };
        // A container of a pod with limits in a systemd slice: the slice
        // is there with its limits before the runtime asks for the scope
        // (the manager would make it without them).
        if let Some(path) = config
            .cgroups_path
            .as_deref()
            .filter(|p| crate::services::cgroups_mode::is_systemd_path(p))
        {
            let (slices, path) = (self.pod_slices.clone(), path.to_string());
            tokio::task::spawn_blocking(move || slices.ensure(&path))
                .await
                .map_err(io::Error::other)
                .and_then(|r| r.map_err(io::Error::other))
                .map_err(io_error)?;
        }
        // The scope of a container with no limits (`services::scope`,
        // the table of `cgroups_mode`): asked for by the command at its
        // beginning, or now.  It is there before the runtime makes the
        // container in it, and the holder it was made around ends when
        // the container is made (`scope_dirs` is dropped).  Without it
        // the start fails: the runtime would make the cgroup by hand in
        // a slice of the manager.
        let scope_dirs = match config
            .cgroups_path
            .as_deref()
            .and_then(crate::services::cgroups_mode::engine_scope_dir)
            // (a monitor without a container leaves the scope to the one
            // that has it)
            .filter(|_| !mc.hold)
        {
            Some(scope_dir) => {
                let id = container.id.clone();
                let leftover = std::path::Path::new(crate::services::cgroups_mode::CGROUP_FS)
                    .join(scope_dir.trim_start_matches('/'));
                let made = tokio::task::spawn_blocking(move || {
                    match super::super::scope::take(&id) {
                        Some(p) => Ok(p),
                        None => {
                            super::super::scope::remove_leftovers(&leftover);
                            super::super::scope::begin(&id)
                        }
                    }
                    .and_then(super::super::scope::Pending::wait)
                })
                .await
                .map_err(io::Error::other)
                .and_then(|r| r)
                .map_err(|e| {
                    io_error(io::Error::new(
                        e.kind(),
                        format!(
                            "cannot make the systemd scope velarx-{}.scope of the container \
                                 (--cgroups=disabled starts it without cgroups): {e}",
                            container.id
                        ),
                    ))
                })?;
                Some(made)
            }
            None => None,
        };
        // `run --no-monitor`: the process this engine split from is the
        // monitor of the container it runs (once).
        let mut moved = None;
        let handed = match (&self.supervision.in_process, config.no_monitor) {
            (Some(handoff), true) if opts.fs_socket.is_none() => {
                handoff.monitor(dir, &opts).map_err(io_error)?
            }
            _ => None,
        };
        let monitor_pid: Option<u32>;
        // (a monitor of its own has the descriptor at a number the
        // engine knows; the one of the process that was split off has
        // it where it received it)
        let own_monitor: bool;
        let daemon_end = match handed {
            Some(daemon_end) => {
                let daemon_end = MonitorConn::boot(daemon_end, start.restore).map_err(io_error)?;
                let monitor = rustix::process::getppid().map_or(0, |p| p.as_raw_nonzero().get());
                monitor_pid = Some(monitor as u32);
                own_monitor = false;
                if let Err(e) = std::fs::write(dir.join(MONITOR_PID_FILE), monitor.to_string()) {
                    debug!(
                        "Cannot write the pid of the monitor of {}: {}",
                        container.id, e
                    );
                }
                daemon_end
            }
            None => {
                let (daemon_end, monitor_end) =
                    std::os::unix::net::UnixStream::pair().map_err(io_error)?;
                // (its first call is there before the monitor starts)
                let daemon_end = MonitorConn::boot(daemon_end, start.restore).map_err(io_error)?;
                // The engine of a command is no server: the monitor of a
                // container it leaves running must not die with the
                // scope of its caller (podman's libpod-conmon scope): it
                // starts in `monitor` of the container's scope (`no-conmon`: it stays where it is).
                // The server's container has `monitor` next to its
                // `container` (`CgroupManager`); the file says which
                // cgroups go with the container's files.
                // (a systemd scope of `cgroup_manager = "systemd"` is the manager's)
                // (that of a monitor that holds namespaces is the
                // container's, where its removal looks: its own directory
                // is below the container's)
                let recorded = match mc.hold {
                    true => self.mon_dir(&container.id),
                    false => dir.to_path_buf(),
                };
                let server_monitor = match &server_cgroup {
                    Some((cm, path)) => match cm.prepare_container(path) {
                        Ok(monitor) => {
                            if let Err(e) = std::fs::write(recorded.join(CGROUP_FILE), path) {
                                warn!("The cgroup of {} was not recorded: {e}", container.id);
                            }
                            Some(monitor)
                        }
                        // (the runtime would make the cgroup of the pod again,
                        // without the limits its maker gave it)
                        Err(e)
                            if crate::services::cgroup::CgroupManager::foreign_pod_of(path)
                                .is_some() =>
                        {
                            return Err(io_error(e))
                        }
                        Err(e) => {
                            warn!("No cgroup for the monitor of {}: {e}", container.id);
                            None
                        }
                    },
                    None => None,
                };
                let own_cgroup = scope_dirs
                    .as_ref()
                    .map(|d| d.monitor.clone())
                    .or(server_monitor)
                    .filter(|_| {
                        matches!(
                            config.cgroups,
                            CgroupsMode::Unset | CgroupsMode::Enabled | CgroupsMode::Split
                        )
                    });
                let opts = velarx_base::spawn::SpawnOptions {
                    // (the mode first: a container without a scope
                    // does not ask the manager; the server's monitor of
                    // `--cgroups=scope` leaves the server's unit too)
                    scope: (crate::services::cgroups_mode::monitor_needs_scope(
                        config.cgroups,
                        config.cgroups_path.as_deref(),
                    ) && (mc.hold
                        || if self.caller_supervised {
                            self.supervision.systemd_cgroups.get()?
                        } else {
                            config.cgroup_mode == Some(velarx_wire::request::CgroupMode::Scope)
                        })
                        && crate::services::cgroups_mode::scope_manager_answers()?)
                    .then(|| {
                        let scope = crate::services::cgroups_mode::monitor_scope(&container.id);
                        match mc.hold {
                            true => format!("{scope}-hold"),
                            false => scope,
                        }
                    }),
                    ..opts
                };
                let cmd = velarx_base::spawn::command(
                    &velarx_base::spawn::binary(),
                    dir,
                    std::os::fd::AsFd::as_fd(&monitor_end),
                    &opts,
                )
                .map_err(io_error)?;
                // A process that moves to a new cgroup afterwards waits
                // for a grace period of the kernel (5-10 ms of every
                // start), which one made in it does not: `Command`
                // cannot do that, so the monitor of a container with
                // cgroups of the engine starts through `clone3`.
                let into = own_cgroup.as_deref().and_then(|cg| {
                    velarx_base::spawn::spawn_in_cgroup(
                        &cmd,
                        std::os::fd::AsFd::as_fd(&monitor_end),
                        &opts,
                        cg,
                    )
                    .map_err(|e| debug!("Cannot start the monitor in {}: {e}", cg.display()))
                    .ok()
                });
                let (pid, child) = match into {
                    Some(pid) => (Some(pid), None),
                    None => {
                        let c = tokio::process::Command::from(cmd)
                            .spawn()
                            .map_err(io_error)?;
                        let pid = c.id();
                        // (the kernel refused: into it afterwards, while
                        // the container is made)
                        if let (Some(pid), Some(cg)) = (pid, own_cgroup) {
                            moved = Some(tokio::task::spawn_blocking(move || {
                                if let Err(e) =
                                    std::fs::write(cg.join("cgroup.procs"), pid.to_string())
                                {
                                    warn!("Cannot move the monitor {pid} to {}: {e}", cg.display());
                                }
                            }));
                        }
                        (pid, Some(c))
                    }
                };
                drop(monitor_end);
                monitor_pid = pid;
                own_monitor = true;
                // What podman calls the ConmonPidFile
                if let Some(pid) = pid {
                    if let Err(e) = std::fs::write(dir.join(MONITOR_PID_FILE), pid.to_string()) {
                        debug!(
                            "Cannot write the pid of the monitor of {}: {}",
                            container.id, e
                        );
                    }
                }
                tokio::spawn(async move {
                    match child {
                        Some(mut child) => {
                            let _ = child.wait().await;
                        }
                        None => {
                            if let Some(pid) = pid {
                                reap(pid).await;
                            }
                        }
                    }
                });
                daemon_end
            }
        };
        Ok(Launched {
            daemon_end,
            monitor_pid,
            own_monitor,
            netns_number,
            pod_ns_numbers: mc.fds.pod_ns.clone(),
            moved,
            scope_dirs,
            chain_from,
        })
    }

    /// Write the configuration the monitor reads, and what it needs beside.
    fn write_monitor_config(
        &self,
        start: &MonitorStart<'_>,
        mc: &MonitorConfig,
    ) -> ContainerResult<()> {
        let written = mc.write(start.dir);
        say_unwritten(mc, &written);
        written?;
        self.prepare_notify_dir(&start.container.id, start.config)?;
        Ok(())
    }

    /// Have the file systems `jobs` served before the overlays are made over
    /// them by the monitor, which is started for that (`start.early`).
    async fn serve_mounts(
        self: &Arc<Self>,
        start: &mut MonitorStart<'_>,
        mc: &mut MonitorConfig,
        jobs: Vec<velarx_wire::fsserve::FsJob>,
    ) -> ContainerResult<()> {
        let (ours, theirs) = velarx_wire::fsserve::sockets().map_err(io_error)?;
        let setup = velarx_wire::fsserve::MonitorSetup {
            leave_parent: mc.leave_parent,
            private_mounts: mc.private_mounts,
            passthrough: mc.log.driver == crate::monitor::config::LogDriver::Passthrough,
        };
        let id = &start.container.id;
        let title = format!(
            "{} {} {}",
            &id[..id.len().min(12)],
            mc.log.name,
            mc.log.image
        );
        let launched = self
            .launch_monitor(start, mc, Vec::new(), Some(theirs))
            .await?;
        let title = title.trim_end().to_string();
        // (the monitor is waited for: not on a thread of the runtime)
        let (asked, sock) = tokio::task::spawn_blocking(move || {
            let asked = velarx_wire::fsserve::ask_monitor(&ours, title, setup, jobs);
            (asked, ours)
        })
        .await
        .map_err(|e| io_error(io::Error::other(e)))?;
        match asked {
            Ok(()) => {
                start.early = Some(EarlyMonitor { launched, sock });
                Ok(())
            }
            Err(why) => {
                drop(launched);
                self.gave_up(start.dir, sock).await;
                Err(
                    velarx_types::ImageError::from(velarx_graph::DriverError::storage(
                        self.image_service.storage().name(),
                        why,
                    ))
                    .into(),
                )
            }
        }
    }

    /// Give the monitor that serves its configuration and the mounts.
    async fn hand_over(
        &self,
        start: &MonitorStart<'_>,
        mc: &MonitorConfig,
        early: EarlyMonitor,
        rootfs_fds: &[Arc<OwnedFd>],
    ) -> ContainerResult<Launched> {
        use std::os::fd::AsFd;
        let EarlyMonitor { launched, sock } = early;
        let fds: Vec<_> = rootfs_fds.iter().map(|f| f.as_fd()).collect();
        // (the overlays are made: the monitor, which started in the caller's
        // cgroup, moves with what else is in it)
        let sent = self
            .split_callers_cgroup()
            .and_then(|()| self.write_monitor_config(start, mc))
            .and_then(|()| velarx_wire::fsserve::send_go(&sock, &fds).map_err(io_error));
        match sent {
            Ok(()) => Ok(launched),
            Err(e) => {
                drop(launched);
                self.gave_up(start.dir, sock).await;
                Err(e)
            }
        }
    }

    /// The monitor that serves is not given its configuration and ends:
    /// nothing of it is left when the command returns.
    async fn gave_up(&self, dir: &Path, sock: OwnedFd) {
        let ended = tokio::task::spawn_blocking(move || velarx_wire::fsserve::give_up(&sock))
            .await
            .unwrap_or_else(|e| Err(io::Error::other(e)));
        if let Err(e) = ended {
            warn!("The monitor of a start that failed has not ended: {e}");
        }
        let _ = std::fs::remove_file(dir.join(MONITOR_PID_FILE));
    }

    /// Move the processes of the caller's cgroup to its `runtime`
    /// (`--cgroups=split`), once.
    fn split_callers_cgroup(&self) -> ContainerResult<()> {
        if let Some(split) = &self.supervision.split_cgroup {
            split.perform().map_err(|e| {
                ContainerError::InvalidArgument(format!(
                    "--cgroups=split: cannot split the cgroup: {e}"
                ))
            })?;
        }
        Ok(())
    }

    /// Tell the monitor to start the container it created; `events` are
    /// those of the monitor when nothing follows them yet.
    pub(super) async fn start_created(
        self: &Arc<Self>,
        container: &velarx_db::ContainerRecord,
        dir: PathBuf,
        events: Option<MonitorConn>,
        pid: i32,
        attach: bool,
    ) -> ContainerResult<PathBuf> {
        let wait_ms = if attach {
            ATTACH_WAIT.as_millis() as u64
        } else {
            0
        };
        // (its CPUs are tuned once its process is there, before it runs)
        if let Err(e) = self.tune_cpus(container, pid).await {
            if let Some(events) = events {
                self.observe_started(&container.id, events);
            }
            return Err(e);
        }
        // (the state the start changes: what was done to the row since the
        // caller read it, a monitor stopped on the way, is in it; an exit the
        // monitor records from here on stays)
        let seen = self.db.get_container_by_id(&container.id).await?.seen();
        let call_dir = dir.clone();
        let started = tokio::task::spawn_blocking(move || client::start(&call_dir, wait_ms))
            .await
            .map_err(|e| io_error(io::Error::other(e)))?;
        velarx_base::trace::point("start started");
        velarx_lock_core::traced!(saw_start(|s| s.fails = Some(started.is_err())));
        let started = match started {
            Ok(status) => status,
            Err(e)
                if client::monitor_error(&e)
                    .is_some_and(|m| matches!(m, client::MonitorError::Remote { .. })) =>
            {
                let why = match client::monitor_error(&e) {
                    Some(client::MonitorError::Remote { reason, .. }) => reason.clone(),
                    _ => "the container did not start".into(),
                };
                if let Some(events) = events {
                    self.observe_started(&container.id, events);
                }
                let name = self.runtime_for_record(container)?.name();
                return Err(ContainerError::Runtime(crate::container::not_started_for(
                    &name, &why,
                )));
            }
            Err(e) => {
                self.release_network(container).await;
                return Err(io_error(e));
            }
        };
        let started_at = started
            .as_ref()
            .and_then(|s| s.started_ns)
            .map(rfc3339)
            .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());

        // (an exit the monitor recorded since stays)
        let change = velarx_db::StateChange {
            pid: Some(pid),
            started_at: Some(started_at),
            ..velarx_db::StateChange::to(RecordState::Running)
        };
        if !self
            .db
            .update_container_state(&container.id, seen, change)
            .await?
        {
            tracing::debug!("Container {} changed state while it started", container.id);
        }
        velarx_lock_core::traced!(did_start(velarx_lock_core::start::Op::Start));
        if let Some(events) = events {
            self.observe_started(&container.id, events);
        }
        info!("Started container {} with PID {}", container.id, pid);
        self.notify_action(container, "start", Vec::new());
        Ok(dir)
    }

    /// Tell what a user did to the container (the events of every API).
    pub(crate) fn notify_action(
        &self,
        container: &ContainerRecord,
        action: &'static str,
        attributes: Vec<(String, String)>,
    ) {
        let (image, mut labels) = event_details(container);
        labels.extend(attributes);
        let _ = self.lifecycle.notices.send(ContainerNotice::Action {
            id: container.id.clone(),
            name: container.name.clone().unwrap_or_default(),
            image,
            action,
            attributes: labels,
        });
    }

    /// The same, for the container `id` of the database.
    pub async fn notify_action_of(
        &self,
        id: &str,
        action: &'static str,
        attributes: Vec<(String, String)>,
    ) {
        if let Ok(c) = self.db.get_container(id).await {
            self.notify_action(&c, action, attributes);
        }
    }

    pub async fn start(self: &Arc<Self>, id: &str) -> ContainerResult<()> {
        self.start_with(id, false).await.map(|_| ())
    }

    /// [`Self::start`] for the start `check` says.
    pub async fn start_checking(
        self: &Arc<Self>,
        id: &str,
        check: &StartCheck,
    ) -> ContainerResult<()> {
        self.start_as(id, false, check).await.map(|_| ())
    }

    /// The monitor this process started is observed when this process is
    /// one that observes (the engine service); else its connection ends
    /// here.
    fn observe_started(self: &Arc<Self>, id: &str, events: MonitorConn) {
        if self.supervision.observe {
            self.watch_monitor(id.to_string(), events);
        }
    }

    /// Observe the events of a monitor in a task of its own.  The monitor
    /// records them; this only tells this process's clients, and finds the
    /// monitor that ends without a word.
    pub(in crate::services) fn watch_monitor(
        self: &Arc<Self>,
        id: String,
        mut events: MonitorConn,
    ) {
        let svc = Arc::clone(self);
        let key = id.clone();
        let task = tokio::spawn(async move {
            // (a hang up, or what is no reply, ends it)
            while let Ok(Some(r)) = events
                .next::<velarx_wire::monitor::iface::Subscribed>()
                .await
            {
                if let Some(event) = r.parameters.event.and_then(|e| e.into_event()) {
                    // (the monitor records what it says itself)
                    if let Err(e) = svc.observe_event(&id, event).await {
                        warn!("Cannot tell of an event of container {}: {}", id, e);
                    }
                }
            }
            svc.look_after_monitor_gone(&id).await;
        });
        self.lifecycle.watch(&key, task.abort_handle());
    }

    /// The lock of the start of a container, held while it is started and
    /// while what the monitor says is recorded: a file of the monitors'
    /// directory, locked with `flock` (released when the process ends).
    pub(in crate::services) async fn start_lock(&self, id: &str) -> ContainerResult<StartLock> {
        let _file = self.mon_lock(self.start_lock_file(id), id).await?;
        Ok(StartLock { _file })
    }

    /// [`Self::start_lock`] as a step of the start lock program: the take and
    /// the release are noted.
    pub(in crate::services) async fn start_lock_held(
        &self,
        id: &str,
    ) -> ContainerResult<StartHeld> {
        let lock = self.start_lock(id).await?;
        velarx_lock_core::traced!(did_start(velarx_lock_core::start::Op::Lock));
        Ok(StartHeld { _lock: lock })
    }

    /// The lock file `path` of the monitors' directory for the container
    /// `id`, taken with `flock`.  A container that was removed while this
    /// waited, or that a command names after its removal: the file of the
    /// lock made again is not left behind.
    pub(super) async fn mon_lock(
        &self,
        path: PathBuf,
        id: &str,
    ) -> ContainerResult<velarx_sys::flock::Held> {
        let file = {
            let path = path.clone();
            crate::off_thread(move || velarx_runtime::settle::lock::exclusive(&path))
                .await
                .map_err(io_error)?
        };
        if matches!(
            self.db.get_container(id).await,
            Err(velarx_types::DbError::NotFound(_))
        ) {
            let _ = velarx_runtime::settle::lock::remove_held(&path, &file);
        }
        Ok(file)
    }

    /// The lock file of the container `id` with the extension `ext`.
    pub(super) fn mon_lock_file(&self, id: &str, ext: &str) -> PathBuf {
        self.state_dir
            .join("mon")
            .join(format!("{}.{ext}", &id[..id.len().min(12)]))
    }

    /// The lock of a change of the configuration and the bundle of a
    /// container (`update`): the lock of its start, so that a start, the
    /// record of its exit and another change wait for it, and the change
    /// knows whether the container runs.
    pub async fn change_lock(&self, id: &str) -> ContainerResult<StartLock> {
        self.start_lock(id).await
    }

    /// The file of the lock of the start of a container.
    pub(in crate::services) fn start_lock_file(&self, id: &str) -> PathBuf {
        self.mon_lock_file(id, "lock")
    }

    /// A start while the monitor waits to restart the container: the
    /// monitor starts it now, on the file systems it mounted (`check` gives
    /// no digest to hold them to).  Whether there was such a monitor.
    pub(super) async fn start_restarting(
        &self,
        id: &str,
        dir: &Path,
        check: &StartCheck,
    ) -> ContainerResult<bool> {
        let status_dir = dir.to_path_buf();
        let status = tokio::task::spawn_blocking(move || client::status(&status_dir))
            .await
            .map_err(|e| io_error(io::Error::other(e)))?;
        let Ok(status) = status else {
            return Ok(false);
        };
        if status.restarting.is_none() {
            // its restart policy started it again, and the record does not
            // say so yet: a second monitor would find it in the runtime
            if matches!(status.state, RunState::Running | RunState::Paused) && status.exit.is_none()
            {
                check.refuse_running(
                    id,
                    "it runs, on the file systems its monitor mounted when it started",
                )?;
                return Err(ContainerError::AlreadyRunning(id.to_string()));
            }
            return Ok(false);
        }
        check.refuse_unchecked(
            id,
            "its monitor waits to restart it (restart policy), on the file systems it mounted when it started",
        )?;
        info!("Starting container {} now, its restart was waiting", id);
        let start_dir = dir.to_path_buf();
        let reply = tokio::task::spawn_blocking(move || client::start(&start_dir, 0))
            .await
            .map_err(|e| io_error(io::Error::other(e)))?;
        // (the monitor records the restart itself)
        if let Err(e) = reply {
            return Err(match client::monitor_error(&e) {
                Some(client::MonitorError::Remote { reason, .. }) => {
                    ContainerError::Runtime(crate::container::RuntimeError::Runtime(reason.clone()))
                }
                _ => io_error(e),
            });
        }
        Ok(true)
    }
}

/// Whether a mount of the user is at /dev/shm or at /dev (`--tmpfs
/// /dev/shm:size=1m`, `-v /dev:/dev`): the runtime made no default one, and
/// the engine leaves the user's as it is.
fn user_has_dev_shm(config: &ContainerConfig) -> bool {
    config
        .mounts
        .iter()
        .any(|m| matches!(velarx_path::clean(&m.target).as_str(), "/dev" | "/dev/shm"))
}

/// A copy of the /dev/shm the process that serves `dir` holds (a monitor's
/// run directory, a sandbox's): None when nothing serves there or it holds
/// none, an error when one serves and does not give it (it may hold one).
pub(in crate::services) fn held_shm(dir: &Path) -> io::Result<Option<OwnedFd>> {
    use velarx_wire::monitor::{client, iface};
    match client::held_fd(dir, iface::HELD_SHM) {
        Ok(fd) => Ok(Some(fd)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(e) if client::is_error(&e, iface::error::NOT_RUNNING) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The /dev/shm of a shareable container: a tmpfs of the size of the
/// container's `--shm-size`, with the label of the container's files, made
/// detached (in no mount table): it goes when the last monitor that holds
/// it does.  None where the engine cannot make one: the container keeps the
/// tmpfs the runtime mounts, and nobody shares it.
pub(in crate::services) fn make_shm(config: &ContainerConfig) -> ContainerResult<Option<OwnedFd>> {
    use crate::container::selinux;
    use rustix::mount::{fsconfig_create, fsconfig_set_string, fsmount, fsopen};
    use rustix::mount::{FsMountFlags, FsOpenFlags, MountAttrFlags};
    let size = config.options.shm_size.unwrap_or(64 << 20);
    let made = fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC).and_then(|fs| {
        fsconfig_set_string(&fs, "mode", "1777")?;
        fsconfig_set_string(&fs, "size", format!("{}k", size.div_ceil(1024)))?;
        fsconfig_create(&fs)?;
        fsmount(
            &fs,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_NOSUID
                | MountAttrFlags::MOUNT_ATTR_NODEV
                | MountAttrFlags::MOUNT_ATTR_NOEXEC,
        )
    });
    let shm = match made {
        Ok(fd) => fd,
        Err(e) => {
            tracing::debug!("cannot make the /dev/shm of the container: {e}");
            return Ok(None);
        }
    };
    let Some(s) = config.selinux.as_ref().filter(|_| selinux::enabled()) else {
        return Ok(Some(shm));
    };
    if let (_, Some(label)) = selinux::labels(s, config.privileged, selinux::Contexts::host()) {
        selinux::relabel_root(&shm, &label).map_err(|e| {
            ContainerError::InvalidArgument(format!("cannot relabel the /dev/shm: {e}"))
        })?;
    }
    Ok(Some(shm))
}

/// What every mount of a container's start is asked with.
struct MountAsk<'a> {
    container: &'a velarx_graph::Writable,
    mapping: Option<&'a velarx_fuse::IdTranslate>,
    /// How the owners are shown by a driver that serves the files
    translate: Option<&'a velarx_fuse::IdTranslate>,
    /// (a container with no user namespace of its own has no mapping to put on
    /// a mount: the identity of the granted ids is never one)
    idmap_mount: bool,
    label: Option<&'a str>,
    volatile: bool,
}

impl MountAsk<'_> {
    fn mount<'b>(
        &'b self,
        purpose: velarx_graph::Purpose,
        (image, layers): &'b (velarx_db::ImageRecord, Vec<velarx_db::LayerRecord>),
        accepted: Option<&'b [Vec<String>]>,
    ) -> velarx_graph::MountRequest<'b> {
        velarx_graph::MountRequest {
            container: self.container,
            purpose,
            image,
            layers,
            mapping: self.mapping,
            translate: self.translate,
            idmap_mount: self.idmap_mount,
            label: self.label,
            verity: match accepted {
                Some(accepted) => velarx_graph::VerityAsk::Enforce { accepted },
                None => velarx_graph::VerityAsk::Off,
            },
            volatile: self.volatile && matches!(purpose, velarx_graph::Purpose::Root),
        }
    }
}

/// The SELinux context of the mounts of a container, when it has one.
pub(in crate::services) fn mount_label(config: &ContainerConfig) -> Option<String> {
    config
        .selinux
        .as_ref()
        .filter(|_| crate::container::selinux::enabled())
        .and_then(|s| {
            use crate::container::selinux;
            selinux::labels(s, config.privileged, selinux::Contexts::host()).1
        })
}

#[cfg(test)]
mod tests {
    use super::{set_namespace_paths, StartCheck};

    /// What a monitor keeps of the namespaces of a pod is found by what
    /// they are, the ones it is in through other containers too: no
    /// process of those is asked, they may have ended (the handoff of a
    /// restore after the engine ended).
    #[test]
    fn the_namespaces_a_process_keeps_of_a_pod_are_found_by_what_they_are() {
        use super::{pod_ns_held_by, Kind};
        use std::os::fd::{AsFd, AsRawFd};
        let dir = tempfile::tempdir().unwrap();
        let records = velarx_netkernel::netns::Records::new(dir.path());
        let ipc = velarx_nsid::open_file("/proc/self/ns/ipc").unwrap();
        let pod = "7a".repeat(32);
        let ns = velarx_nsid::id_of(ipc.as_fd()).unwrap();
        let net = velarx_nsid::own(Kind::Net).unwrap();
        records
            .record_pod(&pod, &[(Kind::Ipc, ns), (Kind::Net, net)])
            .unwrap();
        let held = pod_ns_held_by(&records, &pod, std::process::id()).unwrap();
        // (the first descriptor that is it: this one, or one opened before)
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].0, Kind::Ipc);
        assert!(held[0].1 <= ipc.as_raw_fd());
    }
    use velarx_runtime::container::spec_file::{bind_shm, unbind_shm};
    use velarx_types::digest::Digest;

    /// The /dev/shm of a shareable container is a tmpfs of its size and
    /// mode in no mount table, which the monitor clones for the runtime;
    /// one whose label cannot be set is refused.
    #[test]
    fn the_shm_is_a_tmpfs_in_no_mount_table() {
        use crate::container::selinux;
        use rustix::mount::{open_tree, OpenTreeFlags};
        velarx_base::testing::in_child(|| {
            // (without user namespaces there is nothing this process may mount)
            if velarx_sys::namespace::unshare_user_mapped_to_root(
                rustix::thread::UnshareFlags::NEWNS,
            )
            .is_err()
            {
                return;
            }
            let table = || std::fs::read_to_string("/proc/self/mountinfo").unwrap();
            let before = table();
            let mut config = crate::container::ContainerConfig::default();
            config.options.shm_size = Some(1 << 20);
            let shm = super::make_shm(&config).unwrap().expect("a tmpfs");
            assert_eq!(table(), before, "the /dev/shm is in the mount table");
            let fs = rustix::fs::fstatfs(&shm).unwrap();
            assert_eq!(fs.f_type as u64, 0x0102_1994, "not a tmpfs");
            assert_eq!(fs.f_blocks as u64 * fs.f_bsize as u64, 1 << 20);
            let st = rustix::fs::fstat(&shm).unwrap();
            assert_eq!(st.st_mode & 0o7777, 0o1777);
            // (what the monitor does for the runtime)
            let flags = OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC
                | OpenTreeFlags::AT_EMPTY_PATH;
            let copy = open_tree(&shm, "", flags).unwrap();
            assert_eq!(rustix::fs::fstatfs(&copy).unwrap().f_type, fs.f_type);
            if selinux::enabled() {
                config.selinux = Some(selinux::SelinuxConfig {
                    filetype: Some("no\nlabel".into()),
                    ..Default::default()
                });
                let Err(e) = super::make_shm(&config) else {
                    panic!("a label with a newline is refused");
                };
                assert!(e.to_string().contains("cannot relabel"), "{e}");
            }
        });
    }

    /// A spec with the keys sorted, `linux` (with the
    /// `args` of its seccomp rules) before `process`.
    fn sorted_spec(dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join("config.json");
        std::fs::write(
            &path,
            r#"{"linux": {"namespaces": [{"type": "pid"}, {"type": "ipc"}],
                "seccomp": {"syscalls": [{"names": ["read"], "args": [{"index": 0}]}]}},
                "mounts": [{"destination": "/dev/shm", "type": "tmpfs", "source": "shm"}],
                "ociVersion": "1.0.0", "process": {"args": ["true"]}}"#,
        )
        .unwrap();
        path
    }

    /// The first `args` of the text (what the init of a krun VM runs) is the
    /// command of the process.
    fn first_args_is_the_command(path: &std::path::Path) {
        let text = std::fs::read_to_string(path).unwrap();
        let args = text.find("\"args\"").unwrap();
        assert!(text.find("\"process\"").unwrap() < args, "{text}");
        assert!(args < text.find("\"linux\"").unwrap(), "{text}");
    }

    /// A digest typed for a start that mounts nothing is refused by name;
    /// a start without one, or of the engine, goes on.
    #[test]
    fn a_digest_typed_for_a_start_that_checks_nothing_is_refused() {
        let why = "it runs";
        StartCheck::Engine.refuse_unchecked("c", why).unwrap();
        let none = StartCheck::User {
            digests: Vec::new(),
            option: true,
        };
        none.refuse_unchecked("c", why).unwrap();
        let typed = StartCheck::User {
            digests: vec![digest_of('a')],
            option: true,
        };
        let e = typed.refuse_unchecked("c", why).unwrap_err().to_string();
        assert!(
            e.contains("container c: --verify-image sha256:aaaa")
                && e.contains("it runs: nothing would be checked now"),
            "{e}"
        );
    }

    fn digest_of(c: char) -> Digest {
        format!("sha256:{}", c.to_string().repeat(64))
            .parse()
            .unwrap()
    }

    /// A member whose digests are asked for by name.
    fn member(container: &str, digest: Option<&Digest>, enforced: bool) -> super::MemberImage {
        super::MemberImage {
            container: container.to_string(),
            reference: format!("img-{container}"),
            digest: digest.copied(),
            manifest: None,
            enforced: enforced.then_some("--security-opt verity=enforce"),
            asked: enforced,
        }
    }

    /// A member whose image is held by default only, with the digest of
    /// its manifest.
    fn held(container: &str, digest: Option<&Digest>, manifest: &Digest) -> super::MemberImage {
        super::MemberImage {
            manifest: Some(*manifest),
            asked: false,
            ..member(container, digest, true)
        }
    }

    /// The digests typed on a pod start fit the images of its members: each
    /// enforced image made from a digest is named, each digest names one,
    /// both refused by name before the first member starts.
    #[test]
    fn the_digests_typed_for_a_pod_are_matched_to_the_images_of_its_members() {
        let (a, b, c) = (digest_of('a'), digest_of('b'), digest_of('c'));
        let images = [
            member("web", Some(&a), true),
            member("db", Some(&b), true),
            member("tag", None, true),
            member("loose", Some(&c), false),
        ];
        // both named: starts (the member made from a tag and the one not
        // enforced need none)
        assert_eq!(super::pod_digests_refusal(&images, &[a, b], true), None);
        // one missing: refused naming the container and its image
        let e = super::pod_digests_refusal(&images, std::slice::from_ref(&a), true).unwrap();
        assert!(
            e.contains("container db: img-db: the container was made from the digest sha256:bbbb")
                && e.contains(&format!("pass --verify-image {b}")),
            "{e}"
        );
        // none: the first is named
        let e = super::pod_digests_refusal(&images, &[], true).unwrap();
        assert!(e.contains("container web: img-web"), "{e}");
        // an image held by default only: no digest is needed to start it,
        // and the digest it was made from, or of its manifest, is accepted
        let (d, m) = (digest_of('d'), digest_of('f'));
        let by_default = [held("dflt", Some(&d), &m), held("by-tag", None, &m)];
        assert_eq!(super::pod_digests_refusal(&by_default, &[], false), None);
        assert_eq!(super::pod_digests_refusal(&by_default, &[], true), None);
        for typed in [d, m] {
            assert_eq!(
                super::pod_digests_refusal(&by_default, &[typed], true),
                None
            );
        }
        // a digest of no image, and one of an image that is not enforced
        for stray in [digest_of('d'), c] {
            let typed = [a, b, stray];
            let e = super::pod_digests_refusal(&images, &typed, true).unwrap();
            assert!(
                e.contains(&format!(
                    "--verify-image {stray}: it names no image of the containers that start"
                )),
                "{e}"
            );
        }
        // nothing enforced: the option is refused, the references of a play
        // are not
        let loose = [member("loose", Some(&c), false)];
        let e = super::pod_digests_refusal(&loose, std::slice::from_ref(&c), true).unwrap();
        assert!(e.contains("are not held"), "{e}");
        assert_eq!(super::pod_digests_refusal(&loose, &[c], false), None);
        // not a digest: refused where the texts of the request are typed
        let e = super::verify_image_digests(&["sha256:AB".to_string()])
            .unwrap_err()
            .to_string();
        assert!(e.contains("--verify-image sha256:AB: not a digest"), "{e}");
        assert_eq!(
            super::verify_image_digests(&[format!("sha256:{}", "a".repeat(64))]).unwrap(),
            [a]
        );
        // a play: the digests of the references need not name an enforced
        // image, but an enforced one made from a digest must be named
        assert_eq!(
            super::pod_digests_refusal(&images, &[a, b, digest_of('e')], false),
            None
        );
        let e = super::pod_digests_refusal(&images, &[a], false).unwrap();
        assert!(e.contains("container db"), "{e}");
    }

    /// A member of a pod that runs is not started, so the digests typed are
    /// not refused for it; a user's start of one container still refuses them.
    #[test]
    fn a_member_that_runs_does_not_refuse_the_digests_of_the_pod() {
        let pod = StartCheck::Pod {
            digests: vec![digest_of('a')],
        };
        pod.refuse_running("c", "it runs").unwrap();
        assert!(pod.refuse_unchecked("c", "it was initialized").is_err());
        let user = StartCheck::User {
            digests: pod.typed().to_vec(),
            option: true,
        };
        assert!(user.refuse_running("c", "it runs").is_err());
    }

    #[test]
    fn the_namespaces_joined_at_start_keep_the_process_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = sorted_spec(dir.path());
        set_namespace_paths(&path, &[("ipc", "/proc/7/ns/ipc".to_string())]).unwrap();
        first_args_is_the_command(&path);
        let spec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(spec["linux"]["namespaces"][1]["path"], "/proc/7/ns/ipc");
        assert!(spec["linux"]["namespaces"][0].get("path").is_none());
    }

    #[test]
    fn a_user_dev_shm_is_not_shared() {
        let mount = |t: &str| velarx_wire::request::MountConfig {
            target: t.to_string(),
            ..Default::default()
        };
        for (t, shared) in [
            ("/dev/shm", true),
            ("/dev/shm/", true),
            ("/dev", true),
            ("/dev/pts", false),
            ("/dev/mqueue", false),
            ("/data", false),
        ] {
            let config = crate::container::ContainerConfig {
                mounts: vec![mount(t)],
                ..Default::default()
            };
            assert_eq!(super::user_has_dev_shm(&config), shared, "{t}");
        }
        assert!(!super::user_has_dev_shm(
            &crate::container::ContainerConfig::default()
        ));
    }

    #[test]
    fn the_shared_shm_keeps_the_process_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = sorted_spec(dir.path());
        bind_shm(&path, velarx_nsid::HELD).unwrap();
        first_args_is_the_command(&path);
        let mount = |path: &std::path::Path| {
            let spec: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            spec["mounts"][0].clone()
        };
        assert_eq!(mount(&path)["type"], "bind");
        assert_eq!(mount(&path)["source"], velarx_nsid::HELD);
        // (the monitor names its directory, and a later run the same)
        let held = format!(
            "/run/mon/x/{}",
            velarx_runtime::container::spec_file::HELD_SHM
        );
        bind_shm(&path, &held).unwrap();
        assert_eq!(mount(&path)["source"], held.as_str());
        bind_shm(&path, &held).unwrap();
        assert_eq!(mount(&path)["source"], held.as_str());
        first_args_is_the_command(&path);
        // (a bind of the host's: the spec is not written again)
        bind_shm(&path, "/dev/shm").unwrap();
        let before = std::fs::read(&path).unwrap();
        assert_eq!(mount(&path)["source"], "/dev/shm");
        bind_shm(&path, &held).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        unbind_shm(&path, 1 << 20).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // (a run without the /dev/shm of an earlier one: the runtime's tmpfs)
        let path = sorted_spec(dir.path());
        bind_shm(&path, &held).unwrap();
        unbind_shm(&path, 1 << 20).unwrap();
        assert_eq!(mount(&path)["type"], "tmpfs");
        assert_eq!(mount(&path)["options"][4], "size=1024k");
        first_args_is_the_command(&path);
        let before = std::fs::read(&path).unwrap();
        unbind_shm(&path, 2 << 20).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}
