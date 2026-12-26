// SPDX-License-Identifier: Apache-2.0
// The doc comments are the --help text, which clap prints as written:
// a [OPTIONAL] part stays as it is, not escaped for rustdoc.
#![allow(rustdoc::broken_intra_doc_links)]
use super::*;

#[derive(Subcommand, Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "parsed once into one value; boxing a clap variant means a struct of its own for each"
)]
pub enum ImageCommands {
    #[command(about = "Pull an image from a registry")]
    Pull {
        /// Platform (OS/ARCH[/VARIANT]) of the image to pull from an index
        #[arg(long)]
        platform: Option<String>,
        /// The OS of the image to pull from an index (with --arch, --variant)
        #[arg(long)]
        os: Option<String>,
        /// The architecture of the image to pull from an index
        #[arg(long)]
        arch: Option<String>,
        /// The variant of the architecture of the image to pull
        #[arg(long)]
        variant: Option<String>,
        /// always (the default), missing, never or newer
        #[arg(long, default_value = "always", value_parser = parse_pull_policy)]
        policy: PullPolicy,
        /// How many times a failed pull is tried again
        /// [default: [engine] retry of the configuration, else 3]
        #[arg(long, value_name = "N")]
        retry: Option<u32>,
        /// The time between the tries of --retry [default: [engine] retry_delay of
        /// the configuration, else 1s]
        #[arg(long, value_name = "DURATION")]
        retry_delay: Option<String>,
        /// Pull all tagged images in the repository
        #[arg(long, short = 'a')]
        all_tags: bool,
        /// Print the ID of the image alone, no progress
        #[arg(long, short)]
        quiet: bool,
        /// Refused: velarx pulls no encrypted image
        #[arg(long, hide = true)]
        decryption_key: Vec<String>,
        /// A Docker option with no effect (as in podman)
        #[arg(long, hide = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        disable_content_trust: Option<bool>,
        /// How much the pull fetches: `full` (the default) the whole image;
        /// `progressive` the metadata (TOC + manifest) first, the files when
        /// they are read and the rest in the background; `on-demand` the
        /// files when they are read and nothing else.  `--lazy` alone is
        /// `--lazy=progressive`.  A policy is NAME[:KEY=VALUE,...]
        #[arg(
            long,
            value_name = "POLICY",
            num_args = 0..=1,
            require_equals = true,
            default_value = "full",
            default_missing_value = "progressive"
        )]
        lazy: velarx_proto::lazy::LazyPolicy,
        /// The fetchers of this pull, in the order they are asked: names of
        /// `[[sources.external]]` and `registry`; the default is `registry`
        /// alone, a list without it never asks the registry and cannot pull
        /// a tag (the files a lazy pull fetches later come from `[pull]
        /// sources`)
        #[arg(long, value_name = "NAME,...", value_delimiter = ',')]
        sources: Option<Vec<String>>,
        /// Verify the TLS certificates of the registry; `--tls-verify=false`
        /// also accepts plain HTTP
        #[arg(
            long,
            default_value_t = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true"
        )]
        tls_verify: bool,
        #[command(flatten)]
        access: RegistryAccessArgs,
        /// The images, one after the other (a failure is said, the next goes on)
        #[arg(required = true)]
        image: Vec<String>,
    },

    #[command(about = "Commit container changes to a new image")]
    Commit {
        /// Author name (e.g., "John Doe <john@example.com>")
        #[arg(long, short)]
        author: Option<String>,
        /// Commit message
        #[arg(long, short)]
        message: Option<String>,
        /// Apply Dockerfile instructions to the created image
        #[arg(long, short)]
        change: Vec<String>,
        /// Merge the configuration in this JSON file into that of the image
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Pause the container during the commit, if it runs (the default);
        /// `--pause=false` commits it as it runs
        #[arg(
            long,
            short,
            default_value_t = true,
            hide_default_value = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true"
        )]
        pause: bool,
        /// Image format: oci (Docker formats are not supported)
        #[arg(long, short, default_value = "oci")]
        format: String,
        /// Algorithm of the digests of the new image: sha256 or sha512 (default: that of
        /// the image of the container)
        #[arg(long, value_name = "ALGORITHM")]
        digest: Option<String>,
        /// Add the volumes of the container to the image configuration
        #[arg(long)]
        include_volumes: bool,
        /// Squash all the layers of the image, those of its base too, into one new layer
        #[arg(long, short = 's')]
        squash: bool,
        /// Write the image id to this file
        #[arg(long)]
        iidfile: Option<PathBuf>,
        /// Print the image id only
        #[arg(long, short)]
        quiet: bool,
        /// Container ID or name
        container: String,
        /// Image name (repository[:tag])
        image: Option<String>,
    },

    #[command(about = "Show the changes of an image against its parent layer")]
    Diff {
        /// `json`: {"changed": [...], "added": [...], "deleted": [...]}
        #[arg(long)]
        format: Option<String>,
        /// Image name or ID
        image: String,
    },

    /// Build an image from a Containerfile (runs `velarx-build build`)
    ///
    /// The program is found next to this executable or in PATH, and gets the
    /// global options `--config`, `--log-level` and `--log-format` in front
    /// of the arguments.
    #[command(disable_help_flag = true)]
    Build {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<std::ffi::OsString>,
    },

    #[command(about = "List images", alias = "ls")]
    List {
        #[arg(long, short)]
        all: bool,
        #[command(flatten)]
        out: report::ListOutput,
        #[command(flatten)]
        args: report::ImagesArgs,
    },

    #[command(about = "Remove an image", alias = "rm")]
    Remove {
        /// Remove the containers that use the image; an image that is not
        /// there is no error
        #[arg(long, short)]
        force: bool,
        /// Remove every image
        #[arg(long, short)]
        all: bool,
        /// Do not fail on an image that is not there
        #[arg(long, short)]
        ignore: bool,
        /// Do not delete the untagged parents (velarx has none to keep)
        #[arg(long)]
        no_prune: bool,
        images: Vec<String>,
    },

    #[command(about = "Check if an image exists (exit 0) or not (exit 1)")]
    Exists { image: String },

    #[command(about = "Show the history of an image")]
    History {
        /// Sizes and times for humans
        #[arg(long, short = 'H', default_value_t = true, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        human: bool,
        #[command(flatten)]
        out: report::ListOutput,
        image: String,
    },

    #[command(about = "Show image details")]
    Inspect {
        /// Go template of each image, or `json`
        #[arg(long, short)]
        format: Option<String>,
        #[arg(required = true)]
        images: Vec<String>,
    },

    #[command(about = "Tag an image")]
    Tag {
        source: String,
        #[arg(required = true)]
        targets: Vec<String>,
    },

    #[command(about = "Remove names from an image (all of them without a name)")]
    Untag { image: String, names: Vec<String> },

    #[command(about = "Push an image to a registry")]
    Push {
        /// Image to push (e.g., docker.io/library/myimage:tag)
        image: String,
        /// Where to push it; by default the name of the image
        destination: Option<String>,
        /// Push all tagged images in the repository
        #[arg(long)]
        all_tags: bool,
        /// Push only the image of a manifest list that has this platform,
        /// OS[/ARCH[/VARIANT]] (ARCH is this host's when not given)
        #[arg(long, value_name = "OS[/ARCH[/VARIANT]]")]
        platform: Option<String>,
        /// No progress
        #[arg(long, short)]
        quiet: bool,
        /// Compression of the layers that are uploaded: gzip, zstd:chunked
        /// or none (by default each layer keeps its own)
        #[arg(long)]
        compression_format: Option<String>,
        /// The compression level of the layers compressed with
        /// --compression-format (gzip 0-9, zstd 1-20)
        #[arg(long)]
        compression_level: Option<i32>,
        /// Compress with --compression-format even a layer the registry has
        /// in another compression (always: velarx knows of no other variant
        /// of a layer)
        #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        force_compression: Option<bool>,
        /// Compress the layers of a dir: destination (gzip)
        #[arg(long)]
        compress: bool,
        /// The helper sinks of this push, in the order they are asked: names
        /// of `[[sinks.external]]`; the destination's own pusher always
        /// follows them, whatever the destination is, and is not named here
        #[arg(long, value_name = "NAME,...", value_delimiter = ',')]
        sinks: Option<Vec<String>>,
        /// The manifest type of the pushed image: oci, the only one
        #[arg(long, short = 'f')]
        format: Option<String>,
        /// Write the digest of the pushed image to this file
        #[arg(long)]
        digestfile: Option<PathBuf>,
        /// How many times a failed push is tried again
        /// [default: [engine] retry of the configuration, else 3]
        #[arg(long, value_name = "N")]
        retry: Option<u32>,
        /// The time between the tries of --retry [default: [engine] retry_delay of
        /// the configuration, else 1s]
        #[arg(long, value_name = "DURATION")]
        retry_delay: Option<String>,
        /// Copy no signature (velarx pushes none)
        #[arg(long)]
        remove_signatures: bool,
        /// A Docker option with no effect (as in podman)
        #[arg(long, hide = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        disable_content_trust: Option<bool>,
        /// Refused: velarx pushes no encrypted image
        #[arg(long, hide = true, allow_hyphen_values = true, value_delimiter = ',')]
        encrypt_layer: Vec<i64>,
        /// Refused: velarx pushes no encrypted image
        #[arg(long, hide = true, allow_hyphen_values = true)]
        encryption_key: Vec<String>,
        #[command(flatten)]
        signing: SigningArgs,
        /// Verify the TLS certificates of the registry; `--tls-verify=false`
        /// also accepts plain HTTP
        #[arg(
            long,
            default_value_t = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true"
        )]
        tls_verify: bool,
        #[command(flatten)]
        access: RegistryAccessArgs,
    },

    #[command(about = "Search registries for images")]
    Search {
        /// Filter the results: stars=N, is-official, is-automated
        #[arg(long, short)]
        filter: Vec<String>,
        /// Go template of each result, or `json`
        #[arg(long)]
        format: Option<String>,
        /// The results of each registry (default 25)
        #[arg(long)]
        limit: Option<i64>,
        /// List the tags of the repository TERM names
        #[arg(long)]
        list_tags: bool,
        /// Do not truncate the descriptions
        #[arg(long)]
        no_trunc: bool,
        /// Show the stars and the official and automated columns too
        #[arg(long)]
        compatible: bool,
        /// Verify the TLS certificates of the registries (default: as
        /// registries.conf says)
        #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        tls_verify: Option<bool>,
        #[command(flatten)]
        access: RegistryAccessArgs,
        /// REGISTRY/TERM, or a term for the unqualified-search registries
        term: String,
    },

    #[command(
        about = "Sign the manifest of images with GPG, into the signature storage",
        long_about = "Sign the manifest of images with GPG (the gpg of the user), into the \
                      signature storage of registries.d, as containers/image's simple signing: \
                      the signatures `signedBy` of policy.json verifies.  The manifest signed \
                      is the one the registry has for the name"
    )]
    Sign {
        /// Sign all the manifests of a multi-architecture image, the ones its
        /// registry lists (by default one manifest: the one of this host); an
        /// image that is no list is an error
        #[arg(long, short)]
        all: bool,
        /// The key (fingerprint or user id) of the keyring of gpg
        #[arg(long, value_name = "KEY")]
        sign_by: String,
        /// Write the signatures here (`DIR/REPOSITORY@sha256=HEX/signature-N`)
        /// instead of the signature storage of registries.d
        #[arg(short, long, value_name = "DIR")]
        directory: Option<PathBuf>,
        /// The file with the passphrase of the key (gpg asks for it
        /// otherwise)
        #[arg(long, value_name = "PATH")]
        passphrase_file: Option<PathBuf>,
        /// Verify the TLS certificates of the registry; `--tls-verify=false`
        /// also accepts plain HTTP
        #[arg(
            long,
            default_value_t = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true"
        )]
        tls_verify: bool,
        #[command(flatten)]
        access: RegistryAccessArgs,
        /// The images in their registry (`docker://` is accepted)
        #[arg(required = true)]
        images: Vec<String>,
    },

    #[command(about = "Generate a sigstore key pair to sign images with")]
    GenerateSigstoreKey {
        /// Write the private key to PREFIX.private and the public key to
        /// PREFIX.pub
        #[arg(long, value_name = "PREFIX")]
        output_prefix: PathBuf,
        /// The file with the passphrase of the private key (asked for twice
        /// on a terminal when not given)
        #[arg(long, value_name = "PATH")]
        passphrase_file: Option<PathBuf>,
    },

    #[command(subcommand, about = "Manage the trust policy of the registries")]
    Trust(super::trust::TrustCommands),

    #[command(about = "Show the layers of an image as a tree")]
    Tree {
        /// Show the images built on the image instead
        #[arg(long)]
        whatrequires: bool,
        image: String,
    },

    #[command(about = "List the pulls in progress, or cancel them")]
    Pulls {
        /// Only the ids
        #[arg(long, short)]
        quiet: bool,
        /// Do not shorten the ids
        #[arg(long)]
        no_trunc: bool,
        /// Go template of each row (ID, Names, State, Progress, Percent,
        /// Containers, Error), or `json`
        #[arg(long)]
        format: Option<String>,
        /// Cancel the pull of this image: nothing more is fetched and its
        /// staging goes (refused while a container is made on it)
        #[arg(long, value_name = "ID")]
        cancel: Vec<String>,
    },

    #[command(about = "Fetch what a lazily pulled image lacks and verify its layers")]
    Complete {
        #[command(flatten)]
        access: RegistryAccessArgs,
        image: String,
    },

    #[command(about = "Save images to an archive")]
    Save {
        /// File (or directory for oci-dir) to write; by default standard output
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// oci-archive (default) or oci-dir
        #[arg(long, default_value = "oci-archive")]
        format: String,
        /// No progress
        #[arg(long, short)]
        quiet: bool,
        /// Accepted: the arguments are always all images
        #[arg(long, short = 'm')]
        multi_image_archive: bool,
        /// Refused (it is only for docker-dir, which velarx does not write)
        #[arg(long)]
        compress: bool,
        /// Accepted: the layers are always saved uncompressed
        #[arg(long)]
        uncompressed: bool,
        images: Vec<String>,
    },

    #[command(about = "Load images from an archive")]
    Load {
        /// Archive (or oci-dir directory) to read; by default standard input
        #[arg(long, short)]
        input: Option<PathBuf>,
        /// Print only the ids of the loaded images
        #[arg(long, short)]
        quiet: bool,
        /// Platform (OS/ARCH[/VARIANT]) of an archive with several
        #[arg(long)]
        platform: Option<String>,
    },

    #[command(about = "Create an image from the tar of a root file system")]
    Import {
        /// Apply a Dockerfile instruction (CMD, ENV, ...) to the image
        #[arg(long, short)]
        change: Vec<String>,
        /// Comment of the history
        #[arg(long, short)]
        message: Option<String>,
        /// Tar archive, or - for standard input
        file: String,
        /// Name of the image
        name: Option<String>,
        /// No progress
        #[arg(long, short)]
        quiet: bool,
        /// The architecture of the image (default: this host's)
        #[arg(long)]
        arch: Option<String>,
        /// The OS of the image (default: this host's)
        #[arg(long)]
        os: Option<String>,
        /// The variant of the architecture of the image
        #[arg(long)]
        variant: Option<String>,
        /// Algorithm of the digests of the new image: sha256 or sha512 (default: [build] digest)
        #[arg(long, value_name = "ALGORITHM")]
        digest: Option<String>,
    },

    #[command(about = "Remove unused images")]
    Prune {
        /// Remove all unused images, not just dangling ones
        #[arg(long, short)]
        all: bool,
        /// Filter images to prune (e.g., "until=24h")
        #[arg(long)]
        filter: Vec<String>,
        /// Do not prompt for confirmation
        #[arg(long, short)]
        force: bool,
        /// Remove the persistent cache of RUN --mount=type=cache too
        #[arg(long)]
        build_cache: bool,
        /// Remove images used by containers of other tools too (the store
        /// has none)
        #[arg(long)]
        external: bool,
    },
}

/// The signing options of podman's pushes: `--sign-by-sigstore-private-key`
/// is implemented, the others are refused by name.
#[derive(clap::Args, Clone, Debug, Default)]
pub struct SigningArgs {
    /// Also sign the manifest pushed with GPG (the key of the keyring of
    /// gpg), into the signature storage of registries.d (`image sign`)
    #[arg(long, value_name = "KEY", allow_hyphen_values = true)]
    pub sign_by: Option<String>,
    #[arg(long, hide = true, value_name = "PATH")]
    pub sign_by_sigstore: Option<PathBuf>,
    /// Sign the manifests pushed with this sigstore private key (cosign or
    /// `skopeo generate-sigstore-key`)
    #[arg(long, value_name = "PATH")]
    pub sign_by_sigstore_private_key: Option<PathBuf>,
    #[arg(long, hide = true, value_name = "FINGERPRINT")]
    pub sign_by_sq_fingerprint: Option<String>,
    /// The file with the passphrase of the signing key (asked for on a
    /// terminal when not given)
    #[arg(long, value_name = "PATH")]
    pub sign_passphrase_file: Option<PathBuf>,
}

/// The text of the file `path` (a pipe of the shell too, as
/// `<(echo pass)`), at most `limit` bytes; the buffer of a file that is
/// refused is wiped.
pub(crate) fn read_secret(path: &std::path::Path, limit: u64) -> std::io::Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    // (one buffer, never grown: no copy of it is left behind)
    let mut data = zeroize::Zeroizing::new(Vec::with_capacity(limit as usize + 1));
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(std::io::Error::other(format!("larger than {limit} bytes")));
    }
    match String::from_utf8(std::mem::take(&mut *data)) {
        Ok(text) => Ok(text),
        Err(e) => {
            zeroize::Zeroize::zeroize(&mut e.into_bytes());
            Err(std::io::Error::other("not UTF-8 text"))
        }
    }
}

/// What the user types at the terminal after `text`, with no echo.  A ^C
/// ends the command after the terminal is put back: rpassword raises SIGINT
/// before it restores the terminal, which the default action of the signal
/// would leave with no echo.
pub(crate) fn prompt_password(text: &str) -> std::io::Result<String> {
    let before = velarx_sys::catch::ignore(libc::SIGINT);
    let typed = rpassword::prompt_password(text);
    if let Some(before) = before {
        before.restore();
    }
    if matches!(&typed, Err(e) if e.kind() == std::io::ErrorKind::Interrupted) {
        // the signal of the ^C, now that the terminal is back
        let _ =
            rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::INT);
    }
    typed
}

impl SigningArgs {
    /// The key of `--sign-by-sigstore-private-key` and its passphrase, read
    /// from their files: the signing options of the commands that sign
    /// `what`, where the others are errors naming them.
    pub fn spec(&self, what: &str) -> anyhow::Result<Option<velarx_proto::workload::SigningKey>> {
        let refused: Vec<(&str, &str)> = [
            (
                "--sign-by",
                "GPG signing is for `push` and `image sign`",
                self.sign_by.is_some() && what != "push",
            ),
            (
                "--sign-by-sigstore",
                "keyless signing (Fulcio) is not implemented",
                self.sign_by_sigstore.is_some(),
            ),
            (
                "--sign-by-sq-fingerprint",
                "Sequoia signing is not implemented",
                self.sign_by_sq_fingerprint.is_some(),
            ),
        ]
        .into_iter()
        .filter(|(_, _, given)| *given)
        .map(|(name, why, _)| (name, why))
        .collect();
        if !refused.is_empty() {
            anyhow::bail!(
                "{} is not supported for {what}: {}",
                refused
                    .iter()
                    .map(|(n, _)| *n)
                    .collect::<Vec<_>>()
                    .join(", "),
                refused
                    .iter()
                    .map(|(_, w)| *w)
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }
        let Some(key) = &self.sign_by_sigstore_private_key else {
            if self.sign_passphrase_file.is_some() && self.sign_by.is_none() {
                anyhow::bail!("--sign-passphrase-file requires --sign-by-sigstore-private-key");
            }
            return Ok(None);
        };
        let key_text = read_secret(key, 1 << 20)
            .map_err(|e| anyhow::anyhow!("reading the signing key {}: {e}", key.display()))?;
        let passphrase = match &self.sign_passphrase_file {
            Some(file) => {
                let text = zeroize::Zeroizing::new(read_secret(file, 64 << 10).map_err(|e| {
                    anyhow::anyhow!("reading the passphrase file {}: {e}", file.display())
                })?);
                // (the first line, as containers/image reads it)
                text.lines().next().unwrap_or_default().to_string()
            }
            None if rustix::termios::isatty(std::io::stdin()) => {
                prompt_password("Passphrase of the signing key: ")?
            }
            None => String::new(),
        };
        Ok(Some(velarx_proto::workload::SigningKey {
            key: key_text,
            passphrase,
        }))
    }

    /// An error naming the options given: velarx signs no `what`.
    pub fn refuse(&self, what: &str) -> anyhow::Result<()> {
        let given: Vec<&str> = [
            ("--sign-by", self.sign_by.is_some()),
            ("--sign-by-sigstore", self.sign_by_sigstore.is_some()),
            (
                "--sign-by-sigstore-private-key",
                self.sign_by_sigstore_private_key.is_some(),
            ),
            (
                "--sign-by-sq-fingerprint",
                self.sign_by_sq_fingerprint.is_some(),
            ),
            (
                "--sign-passphrase-file",
                self.sign_passphrase_file.is_some(),
            ),
        ]
        .into_iter()
        .filter_map(|(name, given)| given.then_some(name))
        .collect();
        if given.is_empty() {
            return Ok(());
        }
        anyhow::bail!(
            "{} is not supported: velarx signs no {what}",
            given.join(", ")
        )
    }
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
