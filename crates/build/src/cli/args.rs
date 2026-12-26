// SPDX-License-Identifier: Apache-2.0
// The doc comments are the --help text, which clap prints as written:
// a [OPTIONAL] part stays as it is, not escaped for rustdoc.
#![allow(rustdoc::broken_intra_doc_links)]
//! The options of `velarx-build build`: podman's and buildah's.

use std::path::PathBuf;

/// `velarx-build build`: the options and the context.
#[derive(clap::Args, Clone, Debug)]
pub struct BuildArgs {
    /// Name and optionally a tag in the 'name:tag' format (repeatable)
    #[arg(long, short)]
    pub tag: Vec<String>,
    /// The Containerfile (default: Containerfile or Dockerfile of the context); given again, the files are joined into one; - is the standard input, a pipe (<(...)) is read as it
    #[arg(long, short)]
    pub file: Vec<PathBuf>,
    /// Set build-time variables: NAME=VALUE, or NAME for the value of the environment
    #[arg(long)]
    pub build_arg: Vec<String>,
    /// Set metadata for an image
    #[arg(long)]
    pub label: Vec<String>,
    /// Do not use cache when building the image
    #[arg(long)]
    pub no_cache: bool,
    /// Keep the intermediate images and use them as the build cache (the
    /// default, unless `BUILDAH_LAYERS` is `false` or `0`)
    #[arg(
        long,
        default_value_t = layers_default(),
        hide_default_value = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    pub layers: bool,
    /// Remove intermediate containers after a successful build (always
    /// done: `--rm=false` is refused)
    #[arg(
        long,
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    pub rm: bool,
    /// Always remove intermediate containers
    #[arg(long)]
    pub force_rm: bool,
    /// Set the target build stage to build
    #[arg(long)]
    pub target: Option<String>,
    /// Set the target platform for the build (several, comma separated
    /// or repeated: an image for each)
    #[arg(long, value_delimiter = ',')]
    pub platform: Vec<String>,
    /// The OS of the image to build (with --arch, --variant)
    #[arg(long)]
    pub os: Option<String>,
    /// The architecture of the image to build
    #[arg(long)]
    pub arch: Option<String>,
    /// The variant of the architecture of the image to build
    #[arg(long)]
    pub variant: Option<String>,
    /// The ignore file of the context (default: its .containerignore or
    /// .dockerignore)
    #[arg(long)]
    pub ignorefile: Option<PathBuf>,
    #[command(flatten)]
    pub extra: BuildExtra,
    #[command(flatten)]
    pub unsupported: BuildUnsupported,
    /// Add the image to this manifest list, created if missing
    #[arg(long)]
    pub manifest: Option<String>,
    /// Build for every platform all the base images have
    #[arg(long, conflicts_with = "platform")]
    pub all_platforms: bool,
    /// Squash the new layers of the last stage into one on its base
    #[arg(long)]
    pub squash: bool,
    /// Squash all the layers, the base image's too, into one
    #[arg(long)]
    pub squash_all: bool,
    /// The network of the RUN steps: none, host, private, bridge, pasta[:OPTIONS], ns:PATH
    /// or the name of a network (host and ns:PATH need --allow network.host)
    #[arg(long)]
    pub network: Option<String>,
    /// Algorithm of the digests of everything the build makes (layers, configuration,
    /// manifest): sha256 or sha512 (default: [build] digest, else sha256)
    #[arg(long, value_name = "ALGORITHM")]
    pub digest: Option<String>,
    /// Verify the TLS certificates of the registries of the base images
    #[arg(
        long,
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    pub tls_verify: bool,
    /// When to pull the base images: "always", "missing", "never" or "newer" (default "missing")
    #[arg(
        long,
        default_value = "missing",
        hide_default_value = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "always"
    )]
    pub pull: String,
    #[command(flatten)]
    pub access: RegistryAccessArgs,
    /// Write the image id to this file
    #[arg(long)]
    pub iidfile: Option<PathBuf>,
    /// Write the image id to this file, without the `sha256:` prefix
    #[arg(long)]
    pub iidfile_raw: Option<PathBuf>,
    /// Write the digests of the image to this file, as JSON
    #[arg(long)]
    pub metadata_file: Option<PathBuf>,
    /// Suppress the build output
    #[arg(long, short)]
    pub quiet: bool,
    /// Build context directory (default: the directory of the first
    /// Containerfile of `-f`, else the current directory)
    pub context: Option<PathBuf>,
}

/// How a pull or a push authenticates to the registry.
#[derive(clap::Args, Clone, Default)]
pub struct RegistryAccessArgs {
    /// Credentials (USERNAME[:PASSWORD]) for the host you named, not for a
    /// mirror on another host
    #[arg(long)]
    pub creds: Option<String>,
    /// The auth file to use instead of the default ones
    #[arg(long)]
    pub authfile: Option<PathBuf>,
    /// A directory of certificates (*.crt, *.cert and *.key) for the registry
    #[arg(long)]
    pub cert_dir: Option<PathBuf>,
}

impl std::fmt::Debug for RegistryAccessArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryAccessArgs")
            .field("creds", &self.creds.as_ref().map(|_| "<redacted>"))
            .field("authfile", &self.authfile)
            .field("cert_dir", &self.cert_dir)
            .finish()
    }
}

/// The options of podman's build that velarx's build does not have:
/// refused with their names when given.
#[derive(clap::Args, Clone, Debug, Default)]
pub struct BuildUnsupported {
    #[arg(long = "cw", hide = true, allow_hyphen_values = true)]
    pub cw: Option<String>,
    #[arg(long = "decryption-key", hide = true, allow_hyphen_values = true)]
    pub decryption_key: Vec<String>,
    #[arg(long = "sign-by", hide = true, allow_hyphen_values = true)]
    pub sign_by: Option<String>,
    #[arg(long = "log-rusage", hide = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub log_rusage: Option<bool>,
    #[arg(long = "rusage-logfile", hide = true, allow_hyphen_values = true)]
    pub rusage_logfile: Option<String>,
}

impl BuildUnsupported {
    /// The options that were given.
    pub fn given(&self) -> Vec<String> {
        const RUSAGE: &str = "the resource usage of the steps is not logged";
        [
            (
                "--cw",
                "there is no krun runtime to run a confidential workload",
                self.cw.is_some(),
            ),
            (
                "--decryption-key",
                "velarx does not decrypt images",
                !self.decryption_key.is_empty(),
            ),
            (
                "--sign-by",
                "a build does not sign: sign what it made with `push --sign-by` or `image sign --sign-by`, or with `push --sign-by-sigstore-private-key`",
                self.sign_by.is_some(),
            ),
            (
                "--log-rusage",
                RUSAGE,
                self.log_rusage == Some(true),
            ),
            ("--rusage-logfile", RUSAGE, self.rusage_logfile.is_some()),
        ]
        .into_iter()
        .filter(|(_, _, given)| *given)
        .map(|(name, why, _)| format!("{name} ({why})"))
        .collect()
    }
}

/// The options of podman's build that change what the RUN steps run in or
/// the image config, and the few that only take a value.
#[derive(clap::Args, Clone, Debug, Default)]
pub struct BuildExtra {
    /// Format of the manifest and the config of the image: oci (Docker
    /// formats are not supported)
    #[arg(long, value_name = "FORMAT")]
    pub format: Option<String>,
    /// Pull the base images every time
    #[arg(long, hide = true)]
    pub pull_always: bool,
    /// Never pull the base images
    #[arg(long, hide = true)]
    pub pull_never: bool,
    /// Bind mount a volume in the RUN containers
    #[arg(long, short = 'v', value_name = "SRC:DST[:OPTIONS]")]
    pub volume: Vec<String>,
    /// Set an environment variable of the image
    #[arg(long, value_name = "NAME=VALUE")]
    pub env: Vec<String>,
    /// Remove an environment variable of the image
    #[arg(long, value_name = "NAME")]
    pub unsetenv: Vec<String>,
    /// Remove a label of the base image
    #[arg(long, value_name = "NAME")]
    pub unsetlabel: Vec<String>,
    /// File of build arguments, one NAME=VALUE a line
    #[arg(long, value_name = "FILE")]
    pub build_arg_file: Vec<PathBuf>,
    /// Add a host to IP mapping in the RUN containers (HOST:IP)
    #[arg(long, value_name = "HOST:IP")]
    pub add_host: Vec<String>,
    /// DNS servers of the RUN containers
    #[arg(long)]
    pub dns: Vec<String>,
    /// DNS options of the RUN containers
    #[arg(long, alias = "dns-opt")]
    pub dns_option: Vec<String>,
    /// DNS search domains of the RUN containers
    #[arg(long)]
    pub dns_search: Vec<String>,
    /// Add a capability to the RUN containers
    #[arg(long, value_delimiter = ',')]
    pub cap_add: Vec<String>,
    /// Drop a capability of the RUN containers
    #[arg(long, value_delimiter = ',')]
    pub cap_drop: Vec<String>,
    /// Security options of the RUN containers
    #[arg(long)]
    pub security_opt: Vec<String>,
    /// Ulimits of the RUN containers
    #[arg(long, value_delimiter = ',')]
    pub ulimit: Vec<String>,
    /// A device for the RUN containers
    #[arg(long)]
    pub device: Vec<String>,
    /// Size of /dev/shm of the RUN containers
    #[arg(long)]
    pub shm_size: Option<String>,
    /// Write the output of the build to this file
    #[arg(long, value_name = "FILE")]
    pub logfile: Option<PathBuf>,
    /// With --logfile, one file for each platform: FILE_OS_ARCH
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub logsplit: Option<bool>,
    /// How many independent stages to run at the same time (0: as many as there are)
    #[arg(long, value_name = "N")]
    pub jobs: Option<u32>,
    /// A secret for RUN --mount=type=secret: id=ID[,src=ENV_OR_FILE][,env=ENV][,type=file|env]
    #[arg(long, value_name = "SECRET")]
    pub secret: Vec<String>,
    /// An ssh agent for RUN --mount=type=ssh: default (SSH_AUTH_SOCK) or ID[=SOCKET]
    #[arg(long, value_name = "default|ID[=SOCKET]")]
    pub ssh: Vec<String>,
    /// Allow an entitlement the engine configuration enables: network.host
    /// (RUN --network=host, --network=host or ns:PATH), security.insecure (RUN
    /// --security=insecure); repeatable, or a comma separated list
    #[arg(long, value_name = "ENTITLEMENT")]
    pub allow: Vec<String>,
    /// A named context for FROM, COPY --from and RUN --mount from=:
    /// NAME=DIRECTORY, URL or docker-image://IMAGE
    #[arg(long, value_name = "NAME=VALUE")]
    pub build_context: Vec<String>,
    /// The image of the first FROM, instead of the one it names
    #[arg(long = "from", value_name = "IMAGE")]
    pub from_image: Option<String>,
    /// A supplementary group of the RUN containers
    #[arg(long, value_name = "GROUP", value_delimiter = ',')]
    pub group_add: Vec<String>,
    /// No /etc/hosts in the RUN containers
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub no_hosts: Option<bool>,
    /// The standard input of the command is the one of the RUN steps
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub stdin: Option<bool>,
    /// No /etc/hostname in the RUN containers
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub no_hostname: Option<bool>,
    /// The memory limit of the RUN containers
    #[arg(long, short = 'm', allow_hyphen_values = true)]
    pub memory: Option<String>,
    /// The memory and swap limit of the RUN containers (-1: no limit)
    #[arg(long, allow_hyphen_values = true)]
    pub memory_swap: Option<String>,
    /// The CPU period of the RUN containers, in microseconds
    #[arg(long)]
    pub cpu_period: Option<u64>,
    /// The CPU quota of the RUN containers, in microseconds a period
    #[arg(long, allow_hyphen_values = true)]
    pub cpu_quota: Option<i64>,
    /// The CPU shares (relative weight) of the RUN containers
    #[arg(long, short = 'c')]
    pub cpu_shares: Option<u64>,
    /// The CPUs the RUN containers may use (0-3, 0,1)
    #[arg(long)]
    pub cpuset_cpus: Option<String>,
    /// The memory nodes the RUN containers may use
    #[arg(long)]
    pub cpuset_mems: Option<String>,
    /// The cgroup of the RUN containers
    #[arg(long)]
    pub cgroup_parent: Option<String>,
    /// The IPC namespace of the RUN containers (host, private, container:ID, ns:PATH)
    #[arg(long)]
    pub ipc: Option<String>,
    /// The PID namespace of the RUN containers
    #[arg(long)]
    pub pid: Option<String>,
    /// The UTS namespace of the RUN containers
    #[arg(long)]
    pub uts: Option<String>,
    /// The cgroup namespace of the RUN containers (host, private)
    #[arg(long)]
    pub cgroupns: Option<String>,
    /// The user namespace of the RUN containers (host, auto, keep-id, nomap, ns:PATH)
    #[arg(long)]
    pub userns: Option<String>,
    /// A uid mapping of the user namespace of the RUN containers (CONTAINER:HOST:SIZE)
    #[arg(long)]
    pub userns_uid_map: Vec<String>,
    /// A gid mapping of the user namespace of the RUN containers
    #[arg(long)]
    pub userns_gid_map: Vec<String>,
    /// The uid mapping of the RUN containers: the ranges of this user in /etc/subuid
    #[arg(long)]
    pub userns_uid_map_user: Option<String>,
    /// The gid mapping of the RUN containers: the ranges of this group in /etc/subgid
    #[arg(long)]
    pub userns_gid_map_group: Option<String>,
    /// How the RUN steps are isolated: oci (the default) or rootless (the same here)
    #[arg(long)]
    pub isolation: Option<String>,
    /// How many times a failed pull of a base image is tried again
    /// [default: [engine] retry of the configuration, else 3]
    #[arg(long, value_name = "N")]
    pub retry: Option<u32>,
    /// The time between the tries of --retry [default: [engine] retry_delay of
    /// the configuration, else 2s]
    #[arg(long, value_name = "DURATION")]
    pub retry_delay: Option<String>,
    /// The creation time of the image and its history, and the time of its files (seconds since the epoch)
    #[arg(long, value_name = "SECONDS")]
    pub timestamp: Option<i64>,
    /// The creation time of the image and its history (seconds since the epoch;
    /// default: SOURCE_DATE_EPOCH), also the build argument SOURCE_DATE_EPOCH
    #[arg(long, value_name = "SECONDS")]
    pub source_date_epoch: Option<i64>,
    /// With --source-date-epoch: no file of the new layers is newer
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub rewrite_timestamp: Option<bool>,
    /// No history in the image
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub omit_history: Option<bool>,
    /// The final image keeps the labels of its base (default: true)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub inherit_labels: Option<bool>,
    /// Build only the stages the target needs (default: true)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub skip_unused_stages: Option<bool>,
    /// A BuildKit source policy (JSON) that allows, denies or converts the
    /// images of the build: bases, COPY --from and RUN --mount from, also
    /// through --build-context
    #[arg(long, value_name = "PATH")]
    pub source_policy_file: Option<PathBuf>,
    /// Keep the image of every stage (default: false)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub save_stages: Option<bool>,
    /// Label the images of the stages, the built image too, with the name
    /// and the base of the stage (needs --save-stages)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub stage_labels: Option<bool>,
    /// Use the images of the build cache made at most this long ago (1h, 30m)
    #[arg(long, value_name = "DURATION")]
    pub cache_ttl: Option<String>,
    /// Write the files of the image: DIRECTORY, type=local,dest=DIRECTORY,
    /// type=tar,dest=FILE (- for the standard output); repeatable, the image
    /// is built once and written to each (one of them may be -)
    #[arg(long, short = 'o', value_name = "OUTPUT")]
    pub output: Vec<String>,
    /// An option of podman's build that has no effect there either
    #[arg(long, hide = true)]
    pub compress: bool,
    /// `buildx build --load`: the image is in the store of the engine anyway
    #[arg(long, hide = true)]
    pub load: bool,
    /// `buildx build --progress`, as podman's: given and ignored
    #[arg(long, hide = true)]
    pub progress: Option<String>,
    /// A Docker option of podman's build with no effect
    #[arg(long, hide = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub disable_content_trust: Option<bool>,
    /// An annotation of the manifest of the image (NAME=VALUE)
    #[arg(long, value_name = "NAME=VALUE")]
    pub annotation: Vec<String>,
    /// Remove an annotation the image has from its base
    #[arg(long, value_name = "NAME")]
    pub unsetannotation: Vec<String>,
    /// The image keeps the annotations of its base and names it in them (default: true)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub inherit_annotations: Option<bool>,
    /// The annotation org.opencontainers.image.created (default: true)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub created_annotation: Option<bool>,
    /// The label io.velarx.version in the image (default: true, but not with
    /// --timestamp or --source-date-epoch)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub identity_label: Option<bool>,
    /// The RUN steps mount the VOLUMEs of the image: what they write there
    /// is discarded, as Docker's builder does (default: they keep it)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub compat_volumes: Option<bool>,
    /// A repository to take the images of steps from, tried on a miss of the
    /// local cache (needs --layers)
    #[arg(long, value_name = "REPOSITORY")]
    pub cache_from: Vec<String>,
    /// A repository to push the image of every new step to (needs --layers)
    #[arg(long, value_name = "REPOSITORY")]
    pub cache_to: Vec<String>,
    /// A mount for every RUN, as RUN --mount (after the step's own), e.g. type=secret,id=ID
    #[arg(long, value_name = "MOUNT")]
    pub mount: Vec<String>,
    /// A flag for cpp(1), which preprocesses a Containerfile named *.in
    #[arg(long, value_name = "FLAG", allow_hyphen_values = true)]
    pub cpp_flag: Vec<String>,
    /// Make SBOMs with the scanner of a preset: syft, syft-cyclonedx, syft-spdx, trivy, trivy-cyclonedx, trivy-spdx
    #[arg(long, value_name = "PRESET")]
    pub sbom: Option<String>,
    /// The image whose commands make the SBOM
    #[arg(long, value_name = "IMAGE")]
    pub sbom_scanner_image: Option<String>,
    /// A command of the scanner image, with {ROOTFS}, {CONTEXT} and {OUTPUT}
    #[arg(long, value_name = "COMMAND", allow_hyphen_values = true)]
    pub sbom_scanner_command: Vec<String>,
    /// How the documents of several commands are merged (cat, merge-cyclonedx-by-component-name-and-version, merge-spdx-by-package-name-and-versioninfo)
    #[arg(long, value_name = "METHOD")]
    pub sbom_merge_strategy: Option<String>,
    /// A file for the SBOM
    #[arg(long, value_name = "FILE")]
    pub sbom_output: Option<String>,
    /// A file for the package URLs of the SBOM
    #[arg(long, value_name = "FILE")]
    pub sbom_purl_output: Option<String>,
    /// A path in the image for the SBOM
    #[arg(long, value_name = "PATH")]
    pub sbom_image_output: Option<String>,
    /// A path in the image for the package URLs of the SBOM
    #[arg(long, value_name = "PATH")]
    pub sbom_image_purl_output: Option<String>,
    /// A label of the intermediate images (NAME[=VALUE])
    #[arg(long, value_name = "NAME[=VALUE]")]
    pub layer_label: Vec<String>,
    /// The os.version of the image
    #[arg(long, value_name = "VERSION")]
    pub os_version: Option<String>,
    /// A feature of the OS of the image (os.features)
    #[arg(long, value_name = "FEATURE")]
    pub os_feature: Vec<String>,
    /// Pass the proxy variables of this command to the RUN steps (default: true)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub http_proxy: Option<bool>,
    /// As podman's, no effect: the layers of a build are stored
    /// uncompressed
    #[arg(long, short = 'D', hide = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub disable_compression: Option<bool>,
    /// Checked, no effect: the layers of a build are stored uncompressed
    /// (gzip, zstd, zstd:chunked or none)
    #[arg(long, value_name = "FORMAT")]
    pub compression_format: Option<String>,
    /// Checked, no effect (the layers of a build are stored uncompressed)
    #[arg(long, value_name = "LEVEL")]
    pub compression_level: Option<i32>,
    /// Checked, no effect (the layers of a build are stored uncompressed)
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub force_compression: Option<bool>,
    /// A flag of the OCI runtime for the RUN steps (as the global --runtime-flag)
    #[arg(long, value_name = "FLAG")]
    pub runtime_flag: Vec<String>,
    /// A directory of OCI hooks for the RUN steps, in place of the engine's
    /// (as the global --hooks-dir)
    #[arg(long, value_name = "DIR")]
    pub hooks_dir: Vec<PathBuf>,
}

/// podman's default of `--layers`: true, unless `BUILDAH_LAYERS` is `false`
/// or `0`.
fn layers_default() -> bool {
    !std::env::var("BUILDAH_LAYERS").is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
}
