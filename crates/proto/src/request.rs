// SPDX-License-Identifier: Apache-2.0
//! The request to create a container: the same type for the command line
//! (which builds it), the API (which decodes it), the services and the
//! definition of the engine (`ContainerCreate`).

use crate::lazy::LazyPolicy;
pub use crate::modes::{
    cgroup_mode_word, CgroupMode, CgroupsMode, ModeError, NetworkMode, NsMode, UsernsChoice,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;

/// The `sha256:<hex>` and `sha512:<hex>` digests of the references in `texts`
/// (`NAME@sha256:...`, `NAME:TAG@sha512:...`, or an option holding one,
/// `source=NAME@sha256:...`), in order, once each.
pub fn typed_digests<'a>(texts: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for text in texts {
        let mut rest = text;
        while let Some(at) = rest.find('@') {
            rest = &rest[at + 1..];
            // (the algorithm, and the exact number of hex digits it has)
            let (algorithm, digits) = match rest {
                r if r.starts_with("sha256:") => ("sha256:", 64),
                r if r.starts_with("sha512:") => ("sha512:", 128),
                _ => continue,
            };
            let digest = &rest[..rest.len().min(algorithm.len() + digits)];
            let hex = &digest[algorithm.len()..];
            if hex.len() == digits && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                if !out.iter().any(|d| d == digest) {
                    out.push(digest.to_string());
                }
                rest = &rest[digest.len()..];
            }
        }
    }
    out
}

impl CreateContainerRequest {
    /// Whether the container is made in the network mode `wanted`.
    pub fn has_network_mode(&self, wanted: &NetworkMode) -> bool {
        NetworkMode::has(&self.networks, &self.network_mode, wanted)
    }

    /// Whether the container is to share the network namespace of another
    /// (`container:ID`; the members of a pod are made so).
    pub fn joins_network_of_container(&self) -> bool {
        matches!(self.network_mode, NetworkMode::Container(_))
            || self
                .networks
                .iter()
                .any(|n| matches!(NetworkMode::parse(n), NetworkMode::Container(_)))
    }

    /// What a container that is in no pod asks for and its namespaces do
    /// not allow (the namespaces of a member of a pod are those of its infra
    /// container, which the pod checks), to be asked of a request as it was
    /// typed: extra hosts for the network namespace of another container, a
    /// hostname in a UTS namespace that is not its own, a size of /dev/shm
    /// for an IPC namespace that has none of its own.
    pub fn namespace_conflict(&self) -> Option<String> {
        if self.pod.as_deref().is_some_and(|p| !p.is_empty()) {
            return None;
        }
        let invalid = |what: &str| format!("{what}: invalid configuration");
        if !self.add_hosts.is_empty() && self.joins_network_of_container() {
            Some(invalid(
                "cannot set extra host entries when the container is joined to another containers network namespace",
            ))
        } else if !self.hostname.is_empty() && self.uts_mode.is_joined() {
            Some(invalid(
                "cannot set hostname when running in the host UTS namespace",
            ))
        } else if self.shm_size.is_some() && matches!(self.ipc_mode, NsMode::Host | NsMode::Off) {
            Some(format!(
                "cannot set shmsize when running in the {} IPC Namespace",
                self.ipc_mode
            ))
        } else {
            None
        }
    }

    /// The digests the command that made the request typed: those of its
    /// image and of the images mounted in it.  They are what an enforced
    /// start holds the images to.
    pub fn typed_digests(&self) -> Vec<String> {
        typed_digests(
            std::iter::once(self.image.as_str())
                .chain(self.mount.iter().map(String::as_str))
                .chain(self.image_mounts.iter().map(|m| m.image.as_str()))
                .chain(
                    self.mounts
                        .iter()
                        .filter_map(|m| m.image.as_ref())
                        .map(|i| i.image.as_str()),
                ),
        )
    }

    /// The request without the values of its secrets: the variables the
    /// API added for them and the files of `secrets_dir` it mounts, and the
    /// answers of the NRI plugins (they are for the one create).
    pub fn without_secret_values(&self, secrets_dir: &std::path::Path) -> Self {
        let mut r = self.clone();
        r.secrets.clear();
        // (the plugins' answers are for this create: a request made again
        // is shown to the plugins again)
        r.nri = None;
        r.env.retain(|e| !self.secret_env.contains(e));
        r.secret_env.clear();
        r.mounts
            .retain(|m| !std::path::Path::new(&m.source).starts_with(secrets_dir));
        r
    }

    /// The request as it can be asked again: the secrets it resolved by
    /// name, without their values (none when the container ID uses none).
    pub fn with_secrets_by_name(&self, secrets_dir: Option<&std::path::Path>) -> Self {
        let Some(dir) = secrets_dir else {
            return self.clone();
        };
        let mut r = self.without_secret_values(dir);
        r.secrets = self.resolved_secrets.clone();
        r
    }
}

/// What a container is made with: the one creation record of the command
/// line, the CRI and the REST API.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateContainerRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// The entrypoint of the image is dropped and its command kept (Docker's
    /// `"Entrypoint": []`); `[""]` in `entrypoint` drops both
    #[serde(default)]
    pub reset_entrypoint: bool,
    #[serde(default)]
    pub working_dir: String,
    /// `working_dir` is the working directory of an image (the runtime
    /// makes it when it is missing), not a `--workdir`, which must be there.
    #[serde(default)]
    pub image_working_dir: bool,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    /// The hold of the build that makes this container (a RUN step, the
    /// export of `--output`; `ImageHold`): the container is in use while
    /// the hold lives, and goes when it ends.  Only a build sets it (the
    /// REST API clears it): a label or an image cannot, so no other
    /// container is taken for one of a build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_hold: Option<String>,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub group_add: Vec<String>,
    /// The command line that made the container (podman's `CreateCommand`)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub create_command: Vec<String>,
    /// The groups of the process are its group and `group_add` only, not
    /// those the image's /etc/group gives the user (the CRI's `Strict`
    /// supplemental groups policy)
    #[serde(default)]
    pub groups_strict: bool,
    /// The groups of the image come before `group_add`, not after (the
    /// order of the CRI's `Merge` supplemental groups policy)
    #[serde(default)]
    pub groups_image_first: bool,
    /// `--passwd-entry`: the entry added for a user the image lacks
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passwd_entry: Option<String>,
    /// `--group-entry`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_entry: Option<String>,
    /// `--passwd=false`: no entries are added
    #[serde(default)]
    pub no_passwd: bool,
    /// `--unsetenv`: variables of the image and the defaults to drop
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsetenv: Vec<String>,
    /// `--unsetenv-all`
    #[serde(default)]
    pub unsetenv_all: bool,
    /// `--env-merge`: `KEY=VALUE` where VALUE may use `${KEY}` of the image
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_merge: Vec<String>,
    /// `--personality`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personality: Option<String>,
    /// `--hosts-file`: the base of /etc/hosts, a path, `none` or `image`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts_file: Option<String>,
    /// The /etc/hosts of the image, read by the engine for `--hosts-file=image`
    #[serde(skip)]
    pub hosts_image: Option<String>,
    /// `--chrootdirs`: the files the engine mounts in the root are mounted
    /// below these directories too
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chroot_dirs: Vec<String>,
    /// `--hostuser`: users of the host (names or ids) whose /etc/passwd
    /// entries the container gets
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_users: Vec<String>,
    /// `--rdt-class`: the class of service of Intel RDT
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdt_class: Option<String>,
    /// The tuning of the CPUs of the container for low latency (the
    /// high-performance annotations of the CRI): root only, for a container
    /// with a cpuset
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_tuning: Option<CpuTuning>,
    /// The CPUs its monitor runs on, in place of `[cpu] infra_ctr_cpuset`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_cpuset: Option<String>,
    /// `--seccomp-policy`: `default`, or `image` (the profile named by the
    /// label `io.containers.seccomp.profile` of the image)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seccomp_policy: Option<String>,
    /// `--rootfs-propagation`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_propagation: Option<String>,
    /// `--read-only-tmpfs=false`
    #[serde(default)]
    pub no_read_only_tmpfs: bool,
    /// `--no-hostname`: no /etc/hostname
    #[serde(default)]
    pub no_hostname: bool,
    /// `--no-healthcheck`: not even the one of the image
    #[serde(default)]
    pub no_healthcheck: bool,
    /// `--requires`: containers started before this one
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    /// `--shm-size-systemd`: the size of the tmpfs of systemd mode
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size_systemd: Option<u64>,
    /// `--pidfile`: where the monitor writes the pid of the init process
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pidfile: Option<String>,
    /// `--conmon-pidfile`: where the monitor writes its own pid
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conmon_pidfile: Option<String>,
    /// The container whose SELinux label this one shares (the infra
    /// container of its pod), set by the engine, never by a client
    #[serde(skip)]
    pub selinux_share_with: Option<String>,
    #[serde(default)]
    pub mounts: Vec<MountConfig>,
    /// `-v` as typed
    #[serde(default)]
    pub volumes: Vec<String>,
    /// `--mount` as typed
    #[serde(default)]
    pub mount: Vec<String>,
    /// Bind mounts as values (a path may hold any character, which the
    /// text of `-v` cannot say)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bind_mounts: Vec<BindMountRequest>,
    /// Volumes as values (a path may hold any character, which the text of
    /// `-v` cannot say)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volume_mounts: Vec<VolumeMountRequest>,
    /// Mounts of an image as values
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_mounts: Vec<ImageMountRequest>,
    /// What to do with the `VOLUME`s of the image: `bind` (default, an
    /// anonymous volume each), `tmpfs`, `ignore`, or `mkdir` (a directory of
    /// the root file system, made when the image lacks it)
    #[serde(default)]
    pub image_volume: String,
    #[serde(default)]
    pub tmpfs: Vec<String>,
    #[serde(default)]
    pub read_only_rootfs: bool,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub cap_add: Vec<String>,
    #[serde(default)]
    pub cap_drop: Vec<String>,
    /// Capabilities in every set of the process, the ambient one too
    #[serde(default)]
    pub cap_ambient: Vec<String>,
    /// The capability sets do not depend on the user: a process of another
    /// user than root gets the sets of root, and its exec keeps only the
    /// ambient ones (the CRI's, as containerd and CRI-O give them; podman
    /// gives such a user its `cap_add` in every set)
    #[serde(default)]
    pub caps_any_user: bool,
    #[serde(default)]
    pub userns_mode: UsernsChoice,
    #[serde(default)]
    pub uid_mappings: Vec<IdMapping>,
    #[serde(default)]
    pub gid_mappings: Vec<IdMapping>,
    /// `--uidmap` as typed (`[+ug]CONTAINER:[@]PARENT[:SIZE]`)
    #[serde(default)]
    pub uidmap: Vec<String>,
    /// `--gidmap` as typed (`[+ug]CONTAINER:[@]PARENT[:SIZE]`)
    #[serde(default)]
    pub gidmap: Vec<String>,
    #[serde(default)]
    pub subuidname: Option<String>,
    #[serde(default)]
    pub subgidname: Option<String>,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub stdin_open: bool,
    /// Security options
    #[serde(default)]
    pub security_opt: SecurityOptions,
    /// `--security-opt` as given, applied over `security_opt`
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_opts: Vec<String>,
    /// Resource limits
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceLimits>,
    /// Health check configuration
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<crate::health::Healthcheck>,
    /// Restart policy
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_policy: Option<RestartPolicy>,
    /// Network mode (bridge, host, none, container:id)
    #[serde(default)]
    pub network_mode: NetworkMode,
    /// Network names to connect to
    #[serde(default)]
    pub networks: Vec<String>,
    /// Network aliases
    #[serde(default)]
    pub network_aliases: Vec<String>,
    /// The annotations of the pod, for the CNI plugins of the network (the
    /// infra container of a Kubernetes pod; not annotations of the
    /// container)
    #[serde(default)]
    pub cni_annotations: BTreeMap<String, String>,
    /// The subnets the node gives its pods, for the CNI plugins that ask
    /// for `ipRanges`
    #[serde(default)]
    pub cni_ip_ranges: Vec<String>,
    /// DNS servers
    #[serde(default)]
    pub dns: Vec<String>,
    /// DNS search domains
    #[serde(default)]
    pub dns_search: Vec<String>,
    /// DNS options
    #[serde(default)]
    pub dns_options: Vec<String>,
    /// Custom host-to-IP mappings
    #[serde(default)]
    pub add_hosts: Vec<String>,
    /// Port mappings (host:container)
    #[serde(default)]
    pub ports: Vec<PortMapping>,
    /// Exposed ports
    #[serde(default)]
    pub expose: Vec<String>,
    /// Every exposed port, of the image too, on a free host port (`-P`)
    #[serde(default)]
    pub publish_all: bool,
    /// Static IP address
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    /// Static IPv6 address
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip6_address: Option<String>,
    /// MAC address
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    /// Stop signal
    #[serde(default)]
    pub stop_signal: String,
    /// Stop timeout in seconds
    #[serde(default)]
    pub stop_timeout: Option<u32>,
    /// OOM score adjustment
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom_score_adj: Option<i32>,
    /// Disable OOM killer
    #[serde(default)]
    pub oom_kill_disable: bool,
    /// PID limit
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<i64>,
    /// Shared memory size
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size: Option<u64>,
    /// Sysctls
    #[serde(default)]
    pub sysctls: BTreeMap<String, String>,
    /// Ulimits
    #[serde(default)]
    pub ulimits: Vec<Ulimit>,
    /// Log configuration
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_config: Option<LogConfig>,
    /// Devices to add to container
    #[serde(default)]
    pub devices: Vec<DeviceMapping>,
    /// Device cgroup rules
    #[serde(default)]
    pub device_cgroup_rules: Vec<String>,
    /// Run an init process
    #[serde(default)]
    pub init: bool,
    /// Path to init binary
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_path: Option<String>,
    /// PID namespace mode
    #[serde(default)]
    pub pid_mode: NsMode,
    /// IPC namespace mode
    #[serde(default)]
    pub ipc_mode: NsMode,
    /// UTS namespace mode
    #[serde(default)]
    pub uts_mode: NsMode,
    /// Cgroup namespace mode
    #[serde(default)]
    pub cgroupns_mode: NsMode,
    /// Cgroup parent
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_parent: Option<String>,
    /// The cgroup parent is the cgroup of the pod itself (the pod's
    /// `cgroup_parent_is_pod`), set by the engine, never by a client
    #[serde(skip)]
    pub cgroup_parent_is_pod: bool,
    /// Timezone
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Umask
    #[serde(skip_serializing_if = "Option::is_none")]
    pub umask: Option<String>,
    /// Automatically remove container on exit
    #[serde(default)]
    pub auto_remove: bool,
    /// `--rmi`: its image is removed with it, unless another container
    /// uses it
    #[serde(default)]
    pub auto_remove_image: bool,
    /// The root file system may lose what it holds in a crash (the overlay
    /// is mounted `volatile`): a container that is thrown away.  `--rm` has
    /// it already; a build step sets it, as its upper layer is read as soon
    /// as the step ends.
    #[serde(default)]
    pub volatile: bool,
    /// Maximum container runtime in seconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
    /// `--systemd`: `true`, `false` or `always`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub systemd: Option<String>,
    /// Container cidfile path
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cidfile: Option<String>,
    /// Pod to join
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    /// The OCI runtime to make the container with: a name of `[runtimes]`,
    /// or the default one (none, its name or its path); never another path
    /// or a name in PATH.  A member of a pod takes the pod's
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// Global flags of the OCI runtime for this container, after the
    /// engine's (`debug` for `--debug`, as `--runtime-flag` gives them): a
    /// build's `--runtime-flag`
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_flags: Vec<String>,
    /// The directories of the OCI hooks of this container, in place of the
    /// engine's `[containers] hooks_dir` (as `--hooks-dir` gives them): a
    /// build's `--hooks-dir`
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks_dirs: Vec<String>,
    /// Replace existing container with same name
    #[serde(default)]
    pub replace: bool,
    /// Do not create /etc/hosts
    #[serde(default)]
    pub no_hosts: bool,
    /// `progressive` or `on_demand`: run on an image whose pull is in
    /// progress (and pull a missing one that way); `full`: complete the
    /// pull first
    #[serde(default, deserialize_with = "crate::lazy::policy_or_flag")]
    pub lazy: LazyPolicy,
    /// Secrets to add; the API layer turns them into mounts and variables
    #[serde(default)]
    pub secrets: Vec<SecretRef>,
    /// Set by the engine, never by a client: the secrets the API resolved
    /// into `env` and `mounts` (the request kept in the bundle has none)
    #[serde(skip)]
    pub resolved_secrets: Vec<SecretRef>,
    /// Set by the engine, never by a client: the ids of those secrets, of
    /// which the container is recorded a user with its row
    #[serde(skip)]
    pub secret_ids: Vec<String>,
    /// The variables of `env` that are the values of secrets (those the
    /// API added for the secrets, those of a build's RUN step): never
    /// recorded (the request kept in the bundle has none, nor this list)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_env: Vec<String>,
    /// The SELinux level wanted (a restored container's: its processes
    /// keep their labels), taken only when no container's level overlaps
    /// it, else one is allocated
    #[serde(skip)]
    pub preferred_selinux_level: Option<String>,
    /// Set by the engine, never by a client: the container is made from the
    /// archive of a checkpoint and takes no default of this configuration
    #[serde(skip)]
    pub restored: bool,
    /// What the NRI plugins of the CRI frontend asked for, to apply to the
    /// spec the engine makes (it refuses what its policy does not allow, and
    /// a draft that is not the one the plugins saw)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nri: Option<crate::nri::NriAdjust>,
    /// `image` is the directory of the root file system (`PATH[:O]`)
    #[serde(default)]
    pub rootfs: bool,
    /// sd_notify: `container`, `conmon` or `ignore`
    #[serde(default)]
    pub sdnotify: String,
    /// `--cgroups`: enabled, scope, disabled, no-conmon or split
    #[serde(default)]
    pub cgroups: CgroupsMode,
    /// `scope` of a pod's members, set by the pod service (none: the
    /// engine's default); not an option (a create that sets it is
    /// refused): `--cgroups=scope` is resolved into it when the
    /// container is made
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::modes::cgroup_mode_word"
    )]
    pub cgroup_mode: Option<CgroupMode>,
    /// `run --no-monitor`: the process that runs the engine monitors the
    /// container; only the engine that it split from can do it.
    #[serde(default)]
    pub no_monitor: bool,
}

/// Security options for container
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestSecurityOptions"))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityOptions {
    /// Disable seccomp
    #[serde(default)]
    pub seccomp_unconfined: bool,
    /// Custom seccomp profile path or JSON
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seccomp_profile: Option<String>,
    /// SELinux label for the container
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux_label: Option<String>,
    /// SELinux user
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux_user: Option<String>,
    /// SELinux role
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux_role: Option<String>,
    /// SELinux type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux_type: Option<String>,
    /// SELinux level
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux_level: Option<String>,
    /// `label=files`: the files of a privileged container are labelled
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub selinux_files: bool,
    /// AppArmor profile
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apparmor_profile: Option<String>,
    /// Disable AppArmor
    #[serde(default)]
    pub apparmor_unconfined: bool,
    /// No new privileges
    #[serde(default)]
    pub no_new_privileges: bool,
    /// Mask paths (hidden from container)
    #[serde(default)]
    pub mask_paths: Vec<String>,
    /// Read-only paths
    #[serde(default)]
    pub readonly_paths: Vec<String>,
    /// Procfs mount options
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proc_opts: Option<String>,
    /// Paths unmasked (`ALL` for all) of the masked and read-only ones
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmask_paths: Vec<String>,
    /// `label=filetype:TYPE`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selinux_filetype: Option<String>,
    /// `seccomp-bpf=PATH`: a compiled BPF filter
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seccomp_bpf: Option<String>,
    /// `signature=check|require`: kept in the container.  `check` judges the
    /// whole signature policy (`reject` included) at create and at every
    /// start by the engine, and runs an image the policy accepts without a
    /// signature; `require` also refuses an image no signature rule of the
    /// policy accepted a signature of.  Without it the signature rules of
    /// the policy are judged at create only (`reject` refuses pulls)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// `verity=enforce`: the layers of the image (and of the images
    /// mounted in the container) must be the images whose fs-verity digests
    /// the manifest states, at every start
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verity_enforce: bool,
    /// `verity=off`: the chain of trust the engine holds by default is not
    /// held for this container (refused where signatures or digests are
    /// required)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verity_off: bool,
}

impl SecurityOptions {
    /// Apply one `--security-opt` (podman's forms, `=` or the legacy `:`
    /// after the key); an unknown form is an error.
    pub fn apply(&mut self, opt: &str) -> Result<(), String> {
        let (key, value) = match opt.split_once(['=', ':']) {
            Some((k, v)) => (k, Some(v)),
            None => (opt, None),
        };
        let paths = |v: &str| -> Result<Vec<String>, String> {
            v.split(':')
                .map(|p| match p {
                    "ALL" => Ok(p.to_string()),
                    p if p.starts_with('/') => Ok(p.to_string()),
                    p => Err(format!("invalid path `{p}` in the security option `{opt}`")),
                })
                .collect()
        };
        match (key, value) {
            ("no-new-privileges", None | Some("true")) => self.no_new_privileges = true,
            ("no-new-privileges", Some("false")) => self.no_new_privileges = false,
            ("seccomp", Some("unconfined")) => {
                self.seccomp_unconfined = true;
                self.seccomp_profile = None;
            }
            ("seccomp", Some(p)) if !p.is_empty() => {
                self.seccomp_unconfined = false;
                self.seccomp_profile = Some(p.to_string());
            }
            ("apparmor", Some("unconfined")) => self.apparmor_unconfined = true,
            ("apparmor", Some(p)) if !p.is_empty() => self.apparmor_profile = Some(p.to_string()),
            ("label", Some("disable")) => self.selinux_label = Some("disable".into()),
            ("label", Some("nested")) => {
                return Err(
                    "label=nested is not supported (it unmasks /sys/fs/selinux and mounts a \
                     writable selinuxfs, which a container of velarx does not get)"
                        .into(),
                )
            }
            ("label", Some("files")) => self.selinux_files = true,
            ("label", Some(v)) => match v.split_once(':') {
                Some(("user", x)) => self.selinux_user = Some(x.to_string()),
                Some(("role", x)) => self.selinux_role = Some(x.to_string()),
                Some(("type", x)) => self.selinux_type = Some(x.to_string()),
                Some(("level", x)) => self.selinux_level = Some(x.to_string()),
                Some(("filetype", x)) => self.selinux_filetype = Some(x.to_string()),
                _ => return Err(format!("invalid security option `{opt}`")),
            },
            ("mask", Some(v)) if !v.is_empty() => {
                let p = paths(v)?;
                if p.iter().any(|x| x == "ALL") {
                    return Err(format!("invalid security option `{opt}`"));
                }
                self.mask_paths.extend(p);
            }
            ("unmask", Some(v)) if !v.is_empty() => self.unmask_paths.extend(paths(v)?),
            ("systempaths", Some("unconfined")) => self.unmask_paths.push("ALL".into()),
            ("proc-opts", Some(v)) if !v.is_empty() => self.proc_opts = Some(v.to_string()),
            ("verity", Some("enforce")) if !self.verity_off => self.verity_enforce = true,
            ("verity", Some("off")) if !self.verity_enforce => self.verity_off = true,
            ("verity", Some("enforce" | "off")) => {
                return Err("--security-opt verity=enforce and verity=off contradict".into())
            }
            ("verity", v) => {
                return Err(format!(
                    "invalid --security-opt verity value {:?}, must be \"enforce\" or \"off\"",
                    v.unwrap_or_default()
                ))
            }
            ("seccomp-bpf", Some(p)) if p.starts_with('/') => {
                self.seccomp_bpf = Some(p.to_string())
            }
            ("signature", Some(v @ ("check" | "require"))) => {
                // (it can be tightened, never loosened, by a later one too)
                if self.signature.as_deref() != Some("require") {
                    self.signature = Some(v.to_string());
                }
            }
            ("signature", v) => {
                return Err(format!(
                    "invalid --security-opt signature value {:?}, must be \"check\" or \"require\"",
                    v.unwrap_or_default()
                ))
            }
            _ => return Err(format!("unsupported security option `{opt}`")),
        }
        Ok(())
    }
}

/// The resources of a workload (zero, empty: not set), as CRI-O names them
/// in its configuration and in the annotations of a pod.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[serde(deny_unknown_fields)]
pub struct WorkloadResources {
    /// CPU shares
    #[serde(default)]
    pub cpushares: u64,
    /// CFS quota, microseconds
    #[serde(default)]
    pub cpuquota: i64,
    /// CFS period, microseconds
    #[serde(default)]
    pub cpuperiod: u64,
    /// A list of CPUs
    #[serde(default)]
    pub cpuset: String,
    /// The limit in millicores (the quota of the period)
    #[serde(default)]
    pub cpulimit: i64,
}

/// What the engine does to the CPUs of a container for low latency, when it
/// starts (undone when it ends): CRI-O's high-performance hooks.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuTuning {
    /// Its exclusive CPUs are an isolated cpuset partition: out of the
    /// load balancing of the scheduler
    #[serde(default)]
    pub no_load_balancing: bool,
    /// No CFS quota in its cgroup and its pod's
    #[serde(default)]
    pub no_cfs_quota: bool,
    /// The interrupts of its exclusive CPUs
    #[serde(default)]
    pub irq: IrqBalancing,
    /// The `pm_qos_resume_latency_us` of its exclusive CPUs (`0`, `n/a` or
    /// microseconds)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_states: Option<String>,
    /// The cpufreq governor of its exclusive CPUs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq_governor: Option<String>,
    /// The shared CPUs of the node (`[cpu] shared_cpuset`) are added to its
    /// cpuset
    #[serde(default)]
    pub shared_cpus: bool,
    /// The processes of its execs run on one CPU: the first shared one, or
    /// its first
    #[serde(default)]
    pub exec_first_cpu: bool,
}

/// Where the interrupts of the exclusive CPUs of a container go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "proxy", zlink(rename_all = "snake_case"))]
pub enum IrqBalancing {
    /// As anywhere
    #[default]
    Balanced,
    /// Elsewhere: out of the default IRQ affinity and banned for irqbalance
    Off,
    /// Elsewhere, but to the threads of the core of its first CPU
    Housekeeping,
}

/// Resource limits for container
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestResources"))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// CPU quota in microseconds per period
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_quota: Option<i64>,
    /// CPU period in microseconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_period: Option<u64>,
    /// CPU shares (relative weight)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_shares: Option<u64>,
    /// CPU set (e.g., "0-2,4")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpuset_cpus: Option<String>,
    /// Memory set (e.g., "0-1")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpuset_mems: Option<String>,
    /// Memory limit in bytes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<i64>,
    /// Memory + swap limit in bytes (-1 for unlimited)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_swap: Option<i64>,
    /// Memory reservation (soft limit) in bytes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_reservation: Option<i64>,
    /// Block IO weight
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blkio_weight: Option<u16>,
    /// Block IO weight devices
    #[serde(default)]
    pub blkio_weight_device: Vec<WeightDevice>,
    /// Block IO read bandwidth limits
    #[serde(default)]
    pub blkio_device_read_bps: Vec<ThrottleDevice>,
    /// Block IO write bandwidth limits
    #[serde(default)]
    pub blkio_device_write_bps: Vec<ThrottleDevice>,
    /// Block IO read IOPS limits
    #[serde(default)]
    pub blkio_device_read_iops: Vec<ThrottleDevice>,
    /// Block IO write IOPS limits
    #[serde(default)]
    pub blkio_device_write_iops: Vec<ThrottleDevice>,
    /// Device read BPS limit (e.g., "/dev/sda:1mb")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_read_bps: Option<String>,
    /// Device write BPS limit (e.g., "/dev/sda:1mb")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_write_bps: Option<String>,
    /// Device read IOPS limit (e.g., "/dev/sda:1000")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_read_iops: Option<String>,
    /// Device write IOPS limit (e.g., "/dev/sda:1000")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_write_iops: Option<String>,
    /// Shared memory size (shm-size) in bytes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shm_size: Option<u64>,
    /// Cgroup v2 arbitrary configuration (KEY=VALUE pairs)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_conf: Option<std::collections::BTreeMap<String, String>>,
    /// Hugepage limits: page size (`2MB`) and bytes
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hugepage_limits: Vec<HugepageLimit>,
}

impl ResourceLimits {
    /// Whether these are limits of a cgroup (the size of /dev/shm is not).
    pub fn need_cgroup(&self) -> bool {
        self.cpu_quota.is_some()
            || self.cpu_period.is_some()
            || self.cpu_shares.is_some()
            || self.cpuset_cpus.is_some()
            || self.cpuset_mems.is_some()
            || self.memory.is_some()
            || self.memory_swap.is_some()
            || self.memory_reservation.is_some()
            || self.blkio_weight.is_some()
            || !self.blkio_weight_device.is_empty()
            || !self.blkio_device_read_bps.is_empty()
            || !self.blkio_device_write_bps.is_empty()
            || !self.blkio_device_read_iops.is_empty()
            || !self.blkio_device_write_iops.is_empty()
            || self.device_read_bps.is_some()
            || self.device_write_bps.is_some()
            || self.device_read_iops.is_some()
            || self.device_write_iops.is_some()
            || self.cgroup_conf.as_ref().is_some_and(|c| !c.is_empty())
            || !self.hugepage_limits.is_empty()
    }
}

/// A limit of the hugepages of one size.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestHugepageLimit"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HugepageLimit {
    pub page_size: String,
    pub limit: u64,
}

/// The major and minor numbers of a block device.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestDeviceNumbers"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceNumbers {
    pub major: u64,
    pub minor: u64,
}

/// The user and the group that own a file.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestOwner"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// Block IO weight device
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeightDevice {
    /// The device node; empty when `device` names the device
    pub path: String,
    pub weight: u16,
    /// Major and minor numbers of the block device
    #[serde(default)]
    pub device: Option<DeviceNumbers>,
}

/// Block IO throttle device
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThrottleDevice {
    pub path: String,
    pub rate: u64,
}

pub use crate::pod::RestartPolicy;

/// A cgroup device rule (`--device-cgroup-rule 'c 1:3 rwm'`).
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestDeviceRule"))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRule {
    /// `a`, `b` or `c`
    pub typ: String,
    /// None: any
    pub major: Option<i64>,
    pub minor: Option<i64>,
    /// Some of `rwm`
    pub access: String,
}

/// `--device-cgroup-rule 'TYPE MAJOR:MINOR ACCESS'` (`*` for any number).
pub fn parse_device_rule(s: &str) -> Result<DeviceRule, String> {
    let f: Vec<&str> = s.split_whitespace().collect();
    let [typ, nums, access] = f[..] else {
        return Err(format!(
            "invalid device cgroup rule requires type, major:Minor, and access rules: \"{s}\""
        ));
    };
    if !matches!(typ, "a" | "b" | "c") {
        return Err(format!("invalid device type in device-access-add: {typ}"));
    }
    if let Some(c) = access.chars().find(|c| !"rwm".contains(*c)) {
        return Err(format!("invalid device access in device-access-add: {c}"));
    }
    if access.is_empty() {
        return Err(format!(
            "invalid device cgroup rule requires type, major:Minor, and access rules: \"{s}\""
        ));
    }
    let (maj, min) = nums.split_once(':').unwrap_or((nums, "*"));
    let num = |n: &str| -> Result<Option<i64>, String> {
        match n {
            "*" => Ok(None),
            n => n
                .parse::<u32>()
                .map(|v| Some(v.into()))
                .map_err(|_| format!("strconv.ParseUint: parsing \"{n}\": invalid syntax")),
        }
    };
    Ok(DeviceRule {
        typ: typ.to_string(),
        major: num(maj)?,
        minor: num(min)?,
        access: access.to_string(),
    })
}

/// Port mapping
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestPortMapping"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortMapping {
    /// Container port
    pub container_port: u16,
    /// Host port (optional, auto-assigned if not specified)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
    /// Host IP to bind to
    #[serde(default)]
    pub host_ip: String,
    /// Protocol (tcp, udp)
    #[serde(default = "default_protocol")]
    pub protocol: String,
}

fn default_protocol() -> String {
    "tcp".to_string()
}

/// What the RUN steps of a build take from the command line
/// (`build --volume`, `--add-host`, `--dns`, `--cap-add`, `--security-opt`,
/// `--ulimit`, `--device`, `--shm-size`...).
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BuildRun {
    pub volumes: Vec<String>,
    pub add_hosts: Vec<String>,
    pub dns: Vec<String>,
    pub dns_search: Vec<String>,
    pub dns_options: Vec<String>,
    pub cap_add: Vec<String>,
    pub cap_drop: Vec<String>,
    pub security_opts: Vec<String>,
    pub ulimits: Vec<Ulimit>,
    pub devices: Vec<DeviceMapping>,
    pub shm_size: Option<u64>,
    /// `--group-add`
    pub group_add: Vec<String>,
    /// `--no-hosts`
    pub no_hosts: bool,
    /// `--no-hostname`
    pub no_hostname: bool,
    /// `--memory`, `--cpu-*`, `--cpuset-*` (none: no limit)
    pub resources: Option<ResourceLimits>,
    pub cgroup_parent: Option<String>,
    /// `--ipc`: the IPC namespace mode of `run`
    pub ipc: NsMode,
    /// `--pid`: the PID namespace mode of `run`
    pub pid: NsMode,
    /// `--uts`: the UTS namespace mode of `run`
    pub uts: NsMode,
    /// `--cgroupns`: the cgroup namespace mode of `run`
    pub cgroupns: NsMode,
    /// `--userns`: the user namespace mode of `run`
    pub userns: UsernsChoice,
    /// `--userns-uid-map` (`CONTAINER:HOST:SIZE`)
    pub uidmap: Vec<String>,
    /// `--userns-gid-map` (`CONTAINER:HOST:SIZE`)
    pub gidmap: Vec<String>,
    /// `--userns-uid-map-user`
    pub subuidname: Option<String>,
    /// `--userns-gid-map-group`
    pub subgidname: Option<String>,
    /// `--runtime-flag`: global flags of the OCI runtime (`debug` for
    /// `--debug`), after the engine's
    pub runtime_flags: Vec<String>,
    /// `--hooks-dir`: the directories of the OCI hooks, in place of the
    /// engine's
    pub hooks_dirs: Vec<String>,
}

/// Ulimit configuration
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestUlimit"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ulimit {
    pub name: String,
    pub soft: u64,
    pub hard: u64,
}

/// Log configuration
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestLogConfig"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    /// Log driver (json-file, syslog, journald, none)
    #[serde(rename = "type")]
    pub driver: String,
    /// Log driver options
    #[serde(default)]
    pub config: BTreeMap<String, String>,
}

/// Device mapping
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestDevice"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceMapping {
    /// Path on host
    pub path_on_host: String,
    /// Path in container
    pub path_in_container: String,
    /// Cgroup permissions (r, w, m)
    #[serde(default = "default_device_cgroup_permissions")]
    pub cgroup_permissions: String,
    /// The owner of the device node in the container, when the engine
    /// is configured to honour it (`[containers]
    /// device_ownership_from_security_context`); unset or 0: the host node's
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
}

/// The annotation that makes a container an init container of its pod
/// (podman's), with the type `once` or `always`.
pub const INIT_TYPE_ANNOTATION: &str = "io.podman.annotations.init.container.type";

/// `--init-ctr TYPE` of a container in `pod`: the type checked, in podman's
/// words.
pub fn init_container_type(kind: &str, pod: Option<&str>) -> Result<&'static str, String> {
    if pod.is_none_or(str::is_empty) {
        return Err("must specify pod value with init-ctr".into());
    }
    match kind {
        "once" => Ok("once"),
        "always" => Ok("always"),
        _ => Err("init-ctr value must be 'always' or 'once'".into()),
    }
}

/// A volume or a bind mount of another container, as values: a path may
/// hold any character, a `:` too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeFrom {
    /// The destination in the container, absolute, without a trailing `/`
    pub dest: String,
    /// The name of the volume, or the host path of the bind mount
    pub source: String,
    /// `source` is the name of a volume
    pub named: bool,
    /// The options, one each, as the options of `-v`
    pub options: Vec<String>,
}

impl VolumeFrom {
    /// The `-v` text of the mount, for the places that have no values (the
    /// volumes of a pod): a `:` in a path or a `,` in an option is refused,
    /// the text cannot say it.
    pub fn text(&self) -> Result<String, String> {
        if self.source.contains(':')
            || self.dest.contains(':')
            || self.options.iter().any(|o| o.contains([':', ',']))
        {
            return Err(format!(
                "the mount of `{}` has a `:` in its path, which the text of `-v` cannot say",
                self.dest
            ));
        }
        Ok(if self.options.is_empty() {
            format!("{}:{}", self.source, self.dest)
        } else {
            format!("{}:{}:{}", self.source, self.dest, self.options.join(","))
        })
    }
}

/// `--volumes-from CONTAINER[:OPTIONS]`: the destination and the `-v`
/// value of each volume and bind mount of the user that the inspect of the
/// container lists (a tmpfs is not a volume).  OPTIONS, as podman's, are `z`, `ro` and `rw`, which
/// replace the options of the mounts; without them the mounts keep theirs.
pub fn volumes_from_args(
    mounts: &[crate::workload::ContainerMount],
    options: &str,
) -> Result<Vec<VolumeFrom>, String> {
    let (mut ro_rw, mut z) = (false, false);
    if !options.is_empty() {
        for o in options.split(',') {
            match o {
                "z" if z => return Err("cannot set :z more than once in mount options".into()),
                "z" => z = true,
                "ro" | "rw" if ro_rw => {
                    return Err("cannot set ro or rw options more than once".into())
                }
                "ro" | "rw" => ro_rw = true,
                o => {
                    return Err(format!(
                        "invalid option {o:?} specified - volumes from another container can only use z,ro,rw options"
                    ))
                }
            }
        }
    }
    // the options a `-v` takes again
    const KEPT: [&str; 13] = [
        "ro", "noexec", "nosuid", "nodev", "exec", "suid", "dev", "shared", "rshared", "slave",
        "rslave", "U", "idmap",
    ];
    let mut out = Vec::new();
    for m in mounts {
        use crate::workload::MountKind;
        let source = match m.kind {
            MountKind::Volume => &m.name,
            MountKind::Bind => &m.source,
            MountKind::Tmpfs | MountKind::Image => continue,
        };
        let dest = &m.destination;
        let opts: Vec<&str> = if options.is_empty() {
            let mut o: Vec<&str> = m
                .options
                .iter()
                .map(String::as_str)
                .filter(|o| KEPT.contains(o) || o.starts_with("idmap="))
                .collect();
            if m.read_only && !o.contains(&"ro") {
                o.insert(0, "ro");
            }
            o
        } else {
            options.split(',').collect()
        };
        let dest = format!("/{}", dest.trim_matches('/'));
        out.push(VolumeFrom {
            dest,
            source: source.clone(),
            named: m.kind == MountKind::Volume,
            options: opts.iter().map(|o| o.to_string()).collect(),
        });
    }
    Ok(out)
}

impl Ulimit {
    /// `NAME=SOFT[:HARD]`, in podman's words when it is not.
    pub fn parse(s: &str) -> Result<Self, String> {
        let bad = |why: String| {
            format!("ulimit option {s:?} requires name=SOFT:HARD, failed to be parsed: {why}")
        };
        let invalid = || bad(format!("invalid ulimit argument: {s}"));
        let (name, limits) = s.split_once('=').ok_or_else(invalid)?;
        let (soft_str, hard_str) = limits.split_once(':').unwrap_or((limits, limits));
        let value = |v: &str| limit_value(v).ok_or_else(invalid);
        let (soft, hard) = (value(soft_str)?, value(hard_str)?);
        // (an unlimited soft limit under a hard one has words of its own)
        if soft == u64::MAX && hard != u64::MAX {
            return Err(bad(format!(
                "ulimit soft limit must be less than or equal to hard limit: soft: -1 (unlimited), hard: {hard_str}"
            )));
        }
        if soft > hard {
            return Err(bad(format!(
                "ulimit soft limit must be less than or equal to hard limit: {soft_str} > {hard_str}"
            )));
        }
        Ok(Self {
            name: name.to_string(),
            soft,
            hard,
        })
    }
}

const RLIMITS: [&str; 16] = [
    "as",
    "core",
    "cpu",
    "data",
    "fsize",
    "locks",
    "memlock",
    "msgqueue",
    "nice",
    "nofile",
    "nproc",
    "rss",
    "rtprio",
    "rttime",
    "sigpending",
    "stack",
];

/// The type of the limit NAME of `--ulimit`, as the OCI spec has it
/// (`RLIMIT_NOFILE` of `nofile`).
pub fn rlimit_type(name: &str) -> Result<String, String> {
    let lower = name.to_ascii_lowercase();
    let short = lower.strip_prefix("rlimit_").unwrap_or(&lower);
    if !RLIMITS.contains(&short) {
        return Err(format!("invalid ulimit type `{name}`"));
    }
    Ok(format!("RLIMIT_{}", short.to_ascii_uppercase()))
}

/// Whether `s` is a name server of `--dns`: an IP address, a link-local one
/// with its interface (`fe80::1%eth0`).  It is written in a resolv.conf.
pub fn is_dns_server(s: &str) -> bool {
    let (address, zone) = match s.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (s, None),
    };
    let word =
        |z: &str| !z.is_empty() && !z.contains(|c: char| c.is_whitespace() || c.is_control());
    address.parse::<std::net::IpAddr>().is_ok() && zone.is_none_or(word)
}

/// The proxy variables, which `--http-proxy` passes to a container and to the
/// RUN steps of a build.
pub const PROXY_ENV: [&str; 8] = [
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "ftp_proxy",
    "FTP_PROXY",
    "no_proxy",
    "NO_PROXY",
];

/// The variables of the caller's environment `vars` that go to the
/// container: all of them with `--env-host`, else the proxy variables with
/// `--http-proxy`; none that `given` (-e, --env-file) sets.
pub fn host_env(
    all: bool,
    proxy: bool,
    vars: impl Iterator<Item = (String, String)>,
    given: &[String],
) -> Vec<String> {
    let set = |k: &str| {
        given
            .iter()
            .any(|e| e.split_once('=').map_or(e.as_str(), |(n, _)| n) == k)
    };
    vars.filter(|(k, _)| all || (proxy && PROXY_ENV.contains(&k.as_str())))
        .filter(|(k, _)| !set(k))
        .map(|(k, v)| format!("{k}={v}"))
        .collect()
}

/// What the entry `e` of `--env` sets: `KEY=VALUE`, or `KEY` for the value
/// it has in `vars`, the environment of the process (nothing when it has
/// none), or `PREFIX*` for those of its variables whose names start with
/// PREFIX (podman's: a `*` only at the end).  A variable that is not
/// UTF-8 is not passed.
pub fn env_entries(e: &str, vars: impl Iterator<Item = (OsString, OsString)>) -> Vec<String> {
    if e.contains('=') {
        return vec![e.to_string()];
    }
    let mut found: Vec<String> = vars
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, _)| match e.strip_suffix('*') {
            Some(prefix) => k.starts_with(prefix),
            None => k == e,
        })
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    found.sort();
    found
}

/// Whether `tz` has the form of a zone of `--tz` (`Europe/Rome`; `local` is
/// one): a relative path below the zone files.
pub fn is_zone_name(tz: &str) -> bool {
    tz.split('/')
        .all(|c| !c.is_empty() && c != "." && c != "..")
        && tz
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_+-.".contains(&b))
}

/// `--umask`: an octal mask up to 0777.
pub fn parse_umask(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 4 {
        return None;
    }
    u32::from_str_radix(s, 8).ok().filter(|m| *m <= 0o777)
}

/// The namespace that has a sysctl of a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysctlNamespace {
    Net,
    Ipc,
}

/// The namespace of the sysctl `key`, with dots; none for one that is not
/// namespaced, which no container can set (podman's list).
pub fn sysctl_namespace(key: &str) -> Option<SysctlNamespace> {
    const IPC: [&str; 8] = [
        "kernel.msgmax",
        "kernel.msgmnb",
        "kernel.msgmni",
        "kernel.sem",
        "kernel.shmall",
        "kernel.shmmax",
        "kernel.shmmni",
        "kernel.shm_rmid_forced",
    ];
    if key.starts_with("net.") {
        Some(SysctlNamespace::Net)
    } else if key.starts_with("fs.mqueue.") || IPC.contains(&key) {
        Some(SysctlNamespace::Ipc)
    } else {
        None
    }
}

impl DeviceMapping {
    /// `HOST[:CONTAINER][:PERMISSIONS]`, or a CDI device name, as podman's
    /// `ParseDevice` reads it: the permissions are some of `r`, `w` and `m`
    /// (each once); a second part is the permissions when it is some, else
    /// it must be the absolute path in the container, and when it is the
    /// permissions they are those of a third part too (the second wins); a
    /// fourth part is refused.  The words of an error are podman's.
    pub fn parse(s: &str) -> Result<Self, String> {
        // not a path: a CDI device, whose name may hold a `:`
        if !s.starts_with('/') {
            return Ok(Self::cdi(s));
        }
        let mode_ok = |m: &str| {
            !m.is_empty()
                && m.bytes()
                    .enumerate()
                    .all(|(i, c)| b"rwm".contains(&c) && !m.as_bytes()[..i].contains(&c))
        };
        let mut parts = s.split(':');
        let host = parts.next().unwrap_or_default();
        let (second, third, fourth) = (parts.next(), parts.next(), parts.next());
        if fourth.is_some() {
            return Err(format!("invalid device specification: {s}"));
        }
        let (mut container, mut mode) = (host, "rwm");
        if let Some(m) = third {
            if !mode_ok(m) {
                return Err(format!("invalid device mode: {m}"));
            }
            mode = m;
        }
        if let Some(c) = second {
            if mode_ok(c) {
                mode = c;
            } else if c.starts_with('/') {
                container = c;
            } else {
                return Err(format!("invalid device mode: {c}"));
            }
        }
        Ok(Self {
            path_on_host: host.to_string(),
            path_in_container: container.to_string(),
            cgroup_permissions: mode.to_string(),
            uid: None,
            gid: None,
        })
    }

    /// A CDI device (`vendor.com/class=name`): the name alone, where a path
    /// would be, for the engine to resolve from its spec directories.
    pub fn cdi(name: &str) -> Self {
        Self {
            path_on_host: name.to_string(),
            path_in_container: String::new(),
            cgroup_permissions: default_device_cgroup_permissions(),
            uid: None,
            gid: None,
        }
    }
}

fn default_device_cgroup_permissions() -> String {
    "rwm".to_string()
}

/// Mount configuration for container volumes
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestMount"))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MountConfig {
    /// Source path on host
    pub source: String,
    /// Destination path in container (target)
    pub target: String,
    /// Mount type (bind, volume, tmpfs, etc.)
    #[serde(default)]
    pub mount_type: Option<String>,
    /// Mount options
    #[serde(default)]
    pub options: Vec<String>,
    /// The named volume that is the source
    #[serde(default)]
    pub volume: Option<String>,
    /// Only this directory of the volume
    #[serde(default)]
    pub subpath: Option<String>,
    /// The source is (a directory of) an image
    #[serde(default)]
    pub image: Option<ImageMountConfig>,
    /// The source is a file of an artifact, bound as one of the files of an
    /// image volume
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_volume: Option<ArtifactVolume>,
    /// `U`: the source is given to the user of the container
    #[serde(default)]
    pub chown: bool,
    /// Do not copy the content of the image in a new volume
    #[serde(default)]
    pub nocopy: bool,
    /// `z` or `Z`
    #[serde(default)]
    pub relabel: Option<String>,
    /// `idmap` or `idmap=uids=..;gids=..` as given
    #[serde(default)]
    pub idmap: Option<String>,
    /// The mappings of an idmapped mount, once worked out
    #[serde(default)]
    pub uid_mappings: Vec<IdMapping>,
    #[serde(default)]
    pub gid_mappings: Vec<IdMapping>,
    /// `O`: an overlay with the source as its lower layer
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay: Option<OverlayMountConfig>,
    /// The directory of the volume whose `subpath` is mounted, once the
    /// container is created: the monitor looks the sub path up in it at
    /// each start, the source is then where it mounts it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath_root: Option<String>,
    /// The path inside `subpath_root` that the source (a hostPath inside a
    /// volume) is, and `subpath` is below: the lookup in the volume is of
    /// both
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath_via: Option<String>,
    /// A secret file of the container: its owner, ids of the container
    /// (`--secret ...,uid=,gid=`), given through the user namespace
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_owner: Option<Owner>,
    /// The engine added it (its files of the bundle, the init binary, the
    /// notify socket): the inspect does not list it
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub engine: bool,
}

impl MountConfig {
    /// The path below `subpath_root` that is mounted: the place of the
    /// source in the volume (if it is inside one) and the sub path.
    pub fn subpath_in_root(&self) -> Option<String> {
        let sub = self.subpath.as_deref()?;
        Some(match self.subpath_via.as_deref() {
            Some(via) => format!("{via}/{sub}"),
            None => sub.to_string(),
        })
    }
}

/// A place inside the data directory of a volume: the directory and the path
/// in it.  It is looked up there, never by its whole path.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct InVolume {
    pub root: String,
    pub path: String,
}

/// An overlay volume (`-v SRC:DST:O`): the source is the lower layer, the
/// container writes to an upper layer that is its own (discarded when it
/// stops) or the user's (`upperdir=`, `workdir=`).
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct OverlayMountConfig {
    #[serde(default)]
    pub upperdir: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    /// The lower layer (the source given), once the container is created;
    /// the source of the mount is then where the monitor mounts the overlay
    #[serde(default)]
    pub lower: Option<String>,
    /// The data directory of the volume the lower layer is inside of, and the
    /// path in it, when it is inside one: the monitor looks it up there at
    /// each start; the same for the upper and the work directory
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lower_in: Option<InVolume>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upper_in: Option<InVolume>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_in: Option<InVolume>,
    /// The owner of a new upper layer: the root of the container
    #[serde(default)]
    pub owner: Option<Owner>,
}

/// The annotation of a create request that asks for the seccomp notifier:
/// `stop` (the first call the profile denies stops the container) or empty
/// (the calls are logged).
pub const SECCOMP_NOTIFIER_ACTION: &str = "io.velarx.seccomp-notifier-action";

/// A directory or file of the host bind-mounted in a container.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BindMountRequest {
    /// The absolute path on the host
    pub source: String,
    /// The absolute path in the container
    pub target: String,
    /// The options, one each, as the options of `-v` (`ro`, `rslave`, `rro`,
    /// `z`, `idmap=...`)
    #[serde(default)]
    pub options: Vec<String>,
    /// A source that is not there is made, as a directory, instead of
    /// refusing the container (what the CRI of containerd and CRI-O do)
    #[serde(default)]
    pub create_absent: bool,
}

/// A volume mounted in a container: a named one, or an anonymous one.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VolumeMountRequest {
    /// The name of the volume, empty for an anonymous one
    #[serde(default)]
    pub name: String,
    /// The absolute path in the container
    pub target: String,
    /// The options, one each, as the options of `-v`
    #[serde(default)]
    pub options: Vec<String>,
}

/// An image (or a directory of it) to mount, read-only, in a container.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImageMountRequest {
    pub image: String,
    /// The absolute path in the container
    pub target: String,
    pub subpath: Option<String>,
    /// The files of an artifact are not relabelled for this container (a
    /// super privileged one of the CRI)
    #[serde(default)]
    pub keep_labels: bool,
}

/// The image volume an artifact's file is one of.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArtifactVolume {
    /// The id of the artifact: the hex of its manifest digest
    pub image: String,
    /// Where the volume is in the container
    pub target: String,
    pub subpath: Option<String>,
}

/// An image (or a directory of it) mounted in a container.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImageMountConfig {
    /// the name given, then the id of the image
    pub image: String,
    pub subpath: Option<String>,
    /// read-write: changes go to a private layer
    pub rw: bool,
    /// The digest the image was named by (`NAME@sha256:...`): what an
    /// enforced start verifies the image from
    #[serde(default)]
    pub digest: Option<String>,
}

pub use crate::pod::IdMapping;

/// A secret a container uses (`--secret`): a file at `target` (default
/// `/run/secrets/NAME`), or with `env` the variable `target`.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[cfg_attr(feature = "proxy", zlink(rename = "RequestSecret"))]
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SecretRef {
    pub name: String,
    #[serde(default)]
    pub env: bool,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    /// 0 is 0444
    #[serde(default)]
    pub mode: u32,
}

impl SecretRef {
    /// `name[,type=mount|env][,target=T][,uid=N][,gid=N][,mode=OCTAL]`, the
    /// name also as `source=name`, at any place
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut parts = s.split(',').peekable();
        let mut r = Self::default();
        if let Some(name) = parts.next_if(|p| !p.contains('=')) {
            r.name = name.to_string();
        }
        for opt in parts {
            let (k, v) = opt
                .split_once('=')
                .ok_or_else(|| format!("invalid secret option `{opt}`"))?;
            let num = |v: &str, radix| {
                u32::from_str_radix(v, radix).map_err(|_| format!("invalid secret {k} `{v}`"))
            };
            match k {
                "type" => {
                    r.env = match v {
                        "mount" => false,
                        "env" => true,
                        _ => return Err(format!("invalid secret type `{v}`")),
                    }
                }
                "source" => r.name = v.to_string(),
                "target" => r.target = v.to_string(),
                "uid" => r.uid = num(v, 10)?,
                "gid" => r.gid = num(v, 10)?,
                "mode" => r.mode = num(v, 8)?,
                _ => return Err(format!("invalid secret option `{k}`")),
            }
        }
        if r.name.is_empty() {
            return Err(format!("invalid secret `{s}`: no source"));
        }
        Ok(r)
    }
}

/// A limit of `--ulimit`: a number, `-1` or `unlimited`.
pub fn limit_value(s: &str) -> Option<u64> {
    match s {
        "-1" | "unlimited" => Some(u64::MAX),
        _ => s.parse().ok(),
    }
}

#[cfg(test)]
mod volumes_from_tests {
    use super::typed_digests;

    #[test]
    fn the_digests_of_a_command_are_those_of_its_references() {
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        let got = typed_digests([
            format!("quay.io/x/y@sha256:{a}").as_str(),
            format!("type=image,source=z:1@sha256:{b},destination=/i").as_str(),
            format!("again@sha256:{a}").as_str(),
            "no/digest:tag",
            "short@sha256:ab",
            &format!("upper@sha256:{}", a.to_uppercase()),
        ]);
        assert_eq!(got, [format!("sha256:{a}"), format!("sha256:{b}")]);
        // a sha512 is typed with its 128 digits; one of 64 is none
        let long = "ef".repeat(64);
        let got = typed_digests([
            format!("r.io/x:1@sha512:{long}").as_str(),
            format!("r.io/y@sha512:{a}").as_str(),
            format!("r.io/z@sha512:{}", long.to_uppercase()).as_str(),
        ]);
        assert_eq!(got, [format!("sha512:{long}")]);
    }

    use super::volumes_from_args;
    use crate::workload::{ContainerMount, MountKind};

    fn args(mounts: &[ContainerMount], options: &str) -> Result<Vec<String>, String> {
        volumes_from_args(mounts, options)
            .map(|v| v.into_iter().map(|f| f.text().unwrap()).collect())
    }

    fn mount(kind: MountKind, source: &str, dest: &str, ro: bool, opts: &[&str]) -> ContainerMount {
        ContainerMount {
            kind,
            name: if kind == MountKind::Volume {
                source.into()
            } else {
                String::new()
            },
            source: source.into(),
            destination: dest.into(),
            read_only: ro,
            options: opts.iter().map(|o| o.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn the_volumes_and_binds_of_the_user_are_taken() {
        let info = [
            mount(
                MountKind::Volume,
                "v",
                "/v",
                false,
                &["rbind", "rw", "rprivate", "noexec"],
            ),
            mount(
                MountKind::Bind,
                "/host",
                "/b/",
                true,
                &["rbind", "ro", "rprivate"],
            ),
            mount(MountKind::Tmpfs, "", "/t", false, &[]),
            // the hosts file of another container, bound by the user
            mount(MountKind::Bind, "/s/bundles/def/hosts", "/h", false, &[]),
        ];
        assert_eq!(
            volumes_from_args(&info, "")
                .unwrap()
                .iter()
                .map(|f| (f.dest.clone(), f.text().unwrap()))
                .collect::<Vec<_>>(),
            [
                ("/v".to_string(), "v:/v:noexec".to_string()),
                ("/b".to_string(), "/host:/b:ro".to_string()),
                ("/h".to_string(), "/s/bundles/def/hosts:/h".to_string()),
            ]
        );
        // the options asked replace those of the mounts, as podman's
        assert_eq!(
            args(&info, "ro").unwrap(),
            ["v:/v:ro", "/host:/b:ro", "/s/bundles/def/hosts:/h:ro"]
        );
        assert_eq!(
            args(&info, "rw,z").unwrap(),
            ["v:/v:rw,z", "/host:/b:rw,z", "/s/bundles/def/hosts:/h:rw,z"]
        );
    }

    /// A path with a `:` is a path: the mounts are values, and only the text
    /// of `-v` (a pod's volumes) refuses them.
    #[test]
    fn a_path_with_a_colon_is_a_path() {
        for (source, dest) in [("/a:b", "/d"), ("/a", "/d:ro"), ("/:/host", "/x")] {
            let info = [mount(MountKind::Bind, source, dest, false, &[])];
            let got = volumes_from_args(&info, "").unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].source, source);
            assert_eq!(got[0].dest, format!("/{}", dest.trim_matches('/')));
            assert!(!got[0].named && got[0].options.is_empty());
            let e = got[0].text().unwrap_err();
            assert!(e.contains('`') && e.contains(':'), "{e}");
        }
    }

    #[test]
    fn podman_s_options_only() {
        let info = [];
        let e = args(&info, "Z").unwrap_err();
        assert_eq!(
            e,
            "invalid option \"Z\" specified - volumes from another container can only use z,ro,rw options"
        );
        assert!(args(&info, "ro,rw")
            .unwrap_err()
            .contains("ro or rw options more than once"));
        assert!(args(&info, "z,z")
            .unwrap_err()
            .contains(":z more than once"));
        assert!(args(&info, "ro,z").is_ok());
    }
}

#[cfg(test)]
mod namespace_tests {
    use super::*;

    #[test]
    fn options_need_the_namespace_they_act_in() {
        let conflict = |f: &dyn Fn(&mut CreateContainerRequest)| {
            let mut req = CreateContainerRequest::default();
            f(&mut req);
            req.namespace_conflict()
        };
        let uts = |mode: &str| {
            conflict(&|r| {
                r.hostname = "h".into();
                r.uts_mode = NsMode::parse(mode).unwrap();
            })
        };
        for mode in ["host", "container:x", "ns:/proc/1/ns/uts"] {
            assert_eq!(
                uts(mode).as_deref(),
                Some("cannot set hostname when running in the host UTS namespace: invalid configuration"),
                "{mode}"
            );
        }
        assert_eq!(uts("private"), None);
        assert_eq!(conflict(&|r| r.uts_mode = NsMode::Host), None);
        for (mode, word) in [("host", "host"), ("none", "none")] {
            let shm = conflict(&|r| {
                r.shm_size = Some(1 << 20);
                r.ipc_mode = NsMode::parse(mode).unwrap();
            });
            assert_eq!(
                shm,
                Some(format!(
                    "cannot set shmsize when running in the {word} IPC Namespace"
                ))
            );
        }
        assert_eq!(conflict(&|r| r.shm_size = Some(1 << 20)), None);
        let hosts = |mode: &str| {
            conflict(&|r| {
                r.add_hosts = vec!["a:1.2.3.4".into()];
                r.network_mode = NetworkMode::parse(mode);
            })
        };
        assert_eq!(
            hosts("container:x").as_deref(),
            Some("cannot set extra host entries when the container is joined to another containers network namespace: invalid configuration")
        );
        assert_eq!(hosts("host"), None);
        // (no pod is named by an empty name)
        assert!(conflict(&|r| {
            r.pod = Some(String::new());
            r.hostname = "h".into();
            r.uts_mode = NsMode::Host;
        })
        .is_some());
        // (a member of a pod: the pod checks)
        assert_eq!(
            conflict(&|r| {
                r.pod = Some("p".into());
                r.hostname = "h".into();
                r.uts_mode = NsMode::Host;
            }),
            None
        );
    }

    /// The variables of secrets reach the engine (a build's RUN step is a
    /// client), and the request kept has neither them nor their list.
    #[test]
    fn the_request_kept_has_no_variables_of_secrets() {
        let r = CreateContainerRequest {
            env: vec!["A=1".into(), "TOKEN=s3cret".into()],
            secret_env: vec!["TOKEN=s3cret".into()],
            ..Default::default()
        };
        let sent: CreateContainerRequest =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(sent.secret_env, r.secret_env);
        let kept = sent.without_secret_values(std::path::Path::new("/secrets"));
        assert!(!serde_json::to_string(&kept).unwrap().contains("s3cret"));
        assert_eq!(kept.env, ["A=1"]);
    }

    /// The answers of the NRI plugins are for one create: the request kept
    /// to ask for the container again has none.
    #[test]
    fn the_request_kept_has_no_answers_of_plugins() {
        let r = CreateContainerRequest {
            nri: Some(crate::nri::NriAdjust {
                draft: "d".into(),
                answers: vec![],
            }),
            ..Default::default()
        };
        let kept = r.without_secret_values(std::path::Path::new("/secrets"));
        assert!(kept.nri.is_none());
        assert!(r
            .with_secrets_by_name(Some(std::path::Path::new("/s")))
            .nri
            .is_none());
        // (and a request without them has no word of them on the wire)
        assert!(!serde_json::to_string(&kept).unwrap().contains("nri"));
        let back: CreateContainerRequest =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back.nri, r.nri);
    }
}

#[cfg(test)]
mod device_tests {
    use super::DeviceMapping;

    /// Every form, as podman's `ParseDevice` answers it (its error words
    /// where it refuses).
    #[test]
    fn a_device_is_read_as_podman_reads_it() {
        for (spec, want) in [
            ("/dev/null", Ok(("/dev/null", "/dev/null", "rwm"))),
            ("/dev/null:/dev/x", Ok(("/dev/null", "/dev/x", "rwm"))),
            ("/dev/fuse:rw", Ok(("/dev/fuse", "/dev/fuse", "rw"))),
            ("/dev/fuse:mrw", Ok(("/dev/fuse", "/dev/fuse", "mrw"))),
            ("/dev/fuse:m", Ok(("/dev/fuse", "/dev/fuse", "m"))),
            ("/dev/a:/dev/b:r", Ok(("/dev/a", "/dev/b", "r"))),
            ("/dev/a:/dev/b:rwm", Ok(("/dev/a", "/dev/b", "rwm"))),
            // a directory as the source, and as the destination
            (
                "/dev/bus/usb:/dev/usb",
                Ok(("/dev/bus/usb", "/dev/usb", "rwm")),
            ),
            (
                "/dev/dri/:/dev/dri/:rw",
                Ok(("/dev/dri/", "/dev/dri/", "rw")),
            ),
            // a mode in the middle wins over the third part
            ("/dev/a:r:w", Ok(("/dev/a", "/dev/a", "r"))),
            ("/dev/a:r:rw", Ok(("/dev/a", "/dev/a", "r"))),
            // a destination is a path, and a mode is some of r, w, m once each
            ("/dev/a:b", Err("invalid device mode: b")),
            ("/dev/a:b:r", Err("invalid device mode: b")),
            ("/dev/a:", Err("invalid device mode: ")),
            ("/dev/a:rr", Err("invalid device mode: rr")),
            ("/dev/a:x", Err("invalid device mode: x")),
            ("/dev/a:rwmr", Err("invalid device mode: rwmr")),
            ("/dev/a:/dev/b:", Err("invalid device mode: ")),
            ("/dev/a:/dev/b:rr", Err("invalid device mode: rr")),
            ("/dev/a:/dev/b:x", Err("invalid device mode: x")),
            ("/dev/a::r", Err("invalid device mode: ")),
            (
                "/dev/a:/dev/b:r:x",
                Err("invalid device specification: /dev/a:/dev/b:r:x"),
            ),
            (
                "/dev/a:/dev/b:rwm:",
                Err("invalid device specification: /dev/a:/dev/b:rwm:"),
            ),
        ] {
            let got = DeviceMapping::parse(spec)
                .map(|d| (d.path_on_host, d.path_in_container, d.cgroup_permissions));
            let want = want
                .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
                .map_err(str::to_string);
            assert_eq!(got, want, "{spec}");
        }
    }

    #[test]
    fn a_cdi_device_is_its_name() {
        let d = DeviceMapping::parse("vendor.com/class=a:b").unwrap();
        assert_eq!(d.path_on_host, "vendor.com/class=a:b");
        assert_eq!(d.path_in_container, "");
    }
}

#[cfg(test)]
mod env_tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn a_name_without_a_value_or_with_a_star_takes_those_of_the_process() {
        let vars = || {
            let latin1 = OsString::from_vec(vec![0xe9]);
            [
                ("LC_TIME", "it".into()),
                ("LC_ALL", "C".into()),
                ("LC_BAD", latin1),
                ("LCX", "no".into()),
            ]
            .into_iter()
            .map(|(k, v)| (OsString::from(k), v))
        };
        assert_eq!(env_entries("LC_*", vars()), ["LC_ALL=C", "LC_TIME=it"]);
        assert_eq!(env_entries("LC_*=x", vars()), ["LC_*=x"]);
        assert_eq!(env_entries("LCX", vars()), ["LCX=no"]);
        assert_eq!(env_entries("LCX=", vars()), ["LCX="]);
        for none in ["LC_BAD", "NONE", "NONE*"] {
            assert!(env_entries(none, vars()).is_empty(), "{none}");
        }
    }
}

#[cfg(test)]
mod host_env_tests {
    use super::host_env;

    #[test]
    fn the_environment_of_the_caller() {
        let vars = || {
            [
                ("PATH", "/bin"),
                ("https_proxy", "http://p:3128"),
                ("NO_PROXY", "x"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
        };
        assert_eq!(
            host_env(false, true, vars(), &[]),
            ["https_proxy=http://p:3128", "NO_PROXY=x"]
        );
        assert_eq!(host_env(false, false, vars(), &[]), Vec::<String>::new());
        // what -e sets is not taken from the caller
        assert_eq!(
            host_env(
                true,
                true,
                vars(),
                &["PATH=/usr/bin".into(), "NO_PROXY".into()]
            ),
            ["https_proxy=http://p:3128"]
        );
    }
}

#[cfg(test)]
mod mount_tests {
    use super::{BindMountRequest, ImageMountRequest};

    /// What a caller of the API may leave out.
    #[test]
    fn a_mount_without_the_optional_fields_is_read() {
        let image: ImageMountRequest =
            serde_json::from_str(r#"{"image":"x","target":"/i"}"#).unwrap();
        assert!(!image.keep_labels && image.subpath.is_none());
        let bind: BindMountRequest =
            serde_json::from_str(r#"{"source":"/s","target":"/t"}"#).unwrap();
        assert!(!bind.create_absent && bind.options.is_empty());
    }
}
