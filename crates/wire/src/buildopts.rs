// SPDX-License-Identifier: Apache-2.0
//! What a build takes from its client besides the context: the secrets
//! (`--secret`), the named contexts (`--build-context`) and the ssh agents
//! (`--ssh`), read as buildah reads them, and the broker through which the
//! engine asks the client for a new connection to one of its agents.
//!
//! The broker is a stream socket the build call carries: the engine writes
//! the index of an agent (4 bytes, big-endian), the client connects to that
//! agent and answers one byte, 0 with the connected socket (`SCM_RIGHTS`)
//! or 1 when it cannot connect.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::cp::{extract_with, ExtractOptions};
use crate::sbom::SbomResolve;
pub use velarx_proto::buildspec::BuildFlags;

/// What does not go together in the flags of a build.
pub trait BuildFlagsCheck {
    fn check(&self) -> Result<(), String>;
}

impl BuildFlagsCheck for BuildFlags {
    fn check(&self) -> Result<(), String> {
        if self.timestamp.is_some() && self.source_date_epoch.is_some() {
            return Err("--timestamp and --source-date-epoch cannot be used together".into());
        }
        if self.rewrite_timestamp && self.source_date_epoch.is_none() {
            return Err("--rewrite-timestamp needs --source-date-epoch".into());
        }
        self.sbom.resolve()?;
        Ok(())
    }
}

/// The largest value of a secret (BuildKit's limit).
pub const MAX_SECRET: u64 = 500 * 1024;

/// A secret of a build: its id and its value (base64 in the JSON), never
/// printed.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSecret {
    pub id: String,
    #[serde(with = "base64_bytes")]
    pub value: Vec<u8>,
}

impl std::fmt::Debug for BuildSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuildSecret")
            .field("id", &self.id)
            .field("value", &"<redacted>")
            .finish()
    }
}

mod base64_bytes {
    use base64::Engine;
    pub fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s: String = serde::Deserialize::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(serde::de::Error::custom)
    }
}

/// Where the value of a `--secret` is on the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    /// A variable of the environment
    Env(String),
    /// A file
    File(PathBuf),
}

/// `--secret id=ID[,src=ENV_OR_FILE][,env=ENV][,type=file|env]`, by
/// buildah's rules: the source is `src` (or the id); without a type it is
/// the variable when one is named by the id, else the file.
pub fn parse_secret(
    spec: &str,
    has_env: &dyn Fn(&str) -> bool,
) -> Result<(String, SecretSource), String> {
    let syntax =
        || format!("invalid secret `{spec}`: id=ID[,src=ENV_OR_FILE][,env=ENV][,type=file|env]");
    let (mut id, mut src, mut typ) = (None, None, None);
    for token in spec.split(',') {
        let (k, v) = token.split_once('=').ok_or_else(syntax)?;
        match k {
            "id" => id = Some(v.to_string()),
            "src" | "source" => src = Some(v.to_string()),
            "env" => {
                src = Some(v.to_string());
                typ = Some("env");
            }
            "type" => {
                typ = Some(match v {
                    "file" => "file",
                    "env" => "env",
                    _ => return Err("invalid secret type, must be file or env".into()),
                })
            }
            _ => return Err(syntax()),
        }
    }
    let id = id.filter(|i| !i.is_empty()).ok_or_else(syntax)?;
    let src = src.filter(|s| !s.is_empty()).unwrap_or_else(|| id.clone());
    let typ = typ.unwrap_or(if has_env(&id) { "env" } else { "file" });
    Ok((
        id,
        if typ == "env" {
            SecretSource::Env(src)
        } else {
            SecretSource::File(PathBuf::from(src))
        },
    ))
}

/// Read a secret of the client.
pub fn read_secret(
    id: &str,
    source: &SecretSource,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<BuildSecret, String> {
    let value = match source {
        SecretSource::Env(name) => env(name)
            .ok_or_else(|| format!("the secret {id}: no variable {name}"))?
            .into_bytes(),
        SecretSource::File(path) => {
            let mut v = Vec::new();
            std::fs::File::open(path)
                .and_then(|f| f.take(MAX_SECRET + 1).read_to_end(&mut v))
                .map_err(|e| format!("could not parse secrets: {}: {e}", path.display()))?;
            v
        }
    };
    if value.len() as u64 > MAX_SECRET {
        return Err(format!("the secret {id} is larger than {MAX_SECRET} bytes"));
    }
    Ok(BuildSecret {
        id: id.to_string(),
        value,
    })
}

/// A named context of a build, as the request names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextSource {
    /// A directory the client sent at the top of the upload, under this
    /// name.
    Upload(String),
    /// An image.
    Image(String),
    /// A git repository or the URL of a tar.
    Url(String),
}

/// A named context: `--build-context NAME=VALUE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedContextRequest {
    pub name: String,
    pub source: ContextSource,
}

/// What a `--build-context` value names: an image (`docker-image://`,
/// `container-image://`, `docker://`), a URL (http or https, a git
/// repository), else a directory of the client.
pub enum ContextValue {
    Image(String),
    Url(String),
    Dir(PathBuf),
}

/// `NAME=VALUE` of `--build-context`.
pub fn parse_build_context(spec: &str) -> Result<(String, ContextValue), String> {
    let (name, value) = spec
        .split_once('=')
        .filter(|(n, v)| !n.is_empty() && !v.is_empty())
        .ok_or_else(|| format!("invalid build context `{spec}`: NAME=VALUE"))?;
    for p in ["docker-image://", "container-image://", "docker://"] {
        if let Some(i) = value.strip_prefix(p) {
            return Ok((name.to_string(), ContextValue::Image(i.to_string())));
        }
    }
    if is_remote_context(value) {
        return Ok((name.to_string(), ContextValue::Url(value.to_string())));
    }
    if value.contains("://") {
        return Err(format!("unsupported build context `{value}`"));
    }
    Ok((name.to_string(), ContextValue::Dir(PathBuf::from(value))))
}

/// Whether a build context is fetched by the engine, not a directory of
/// the client: an http(s) or `git://` URL, `git@host:path` (buildah's
/// `TempDirForURL`) or `github.com/USER/REPO`.
pub fn is_remote_context(value: &str) -> bool {
    ["http://", "https://", "git://", "git@", "github.com/"]
        .iter()
        .any(|p| value.starts_with(p))
}

/// Whether the Containerfile `-f` names is a URL the engine fetches.
pub fn is_remote_file(value: &str) -> bool {
    value.starts_with("http://") || value.starts_with("https://")
}

/// `--ssh default|ID[=SOCKET]`: the id and the socket of the agent (the
/// default one is `SSH_AUTH_SOCK`).
pub fn parse_ssh(
    spec: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<(String, PathBuf), String> {
    let (id, paths) = match spec.split_once('=') {
        Some((id, p)) => (id, Some(p)),
        None => (spec, None),
    };
    if id.is_empty() {
        return Err(format!("invalid --ssh `{spec}`: default or ID[=SOCKET]"));
    }
    let path = match paths.filter(|p| !p.is_empty()) {
        Some(p) if p.contains(',') => {
            return Err(format!(
                "--ssh {spec}: velarx forwards one agent socket, not key files: load the keys in an agent (ssh-add)"
            ))
        }
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env("SSH_AUTH_SOCK").filter(|s| !s.is_empty()).ok_or_else(|| {
            format!("--ssh {spec}: SSH_AUTH_SOCK is not set: give the socket of an agent")
        })?),
    };
    use std::os::unix::fs::FileTypeExt;
    match std::fs::metadata(&path) {
        Ok(m) if m.file_type().is_socket() => Ok((id.to_string(), path)),
        Ok(_) => Err(format!(
            "--ssh {spec}: {} is not the socket of an agent (velarx forwards agents, not key files: load the keys in one with ssh-add)",
            path.display()
        )),
        Err(e) => Err(format!("--ssh {spec}: {}: {e}", path.display())),
    }
}

/// Serve the engine's asks on `broker` until it closes it: each one is a
/// connection to the agent of that index of `agents`.
pub fn serve_broker(broker: std::os::unix::net::UnixStream, agents: &[PathBuf]) {
    let mut broker = broker;
    loop {
        let mut index = [0u8; 4];
        if broker.read_exact(&mut index).is_err() {
            return;
        }
        let conn = agents
            .get(u32::from_be_bytes(index) as usize)
            .ok_or_else(|| std::io::Error::other("no such agent"))
            .and_then(std::os::unix::net::UnixStream::connect);
        let sent = match conn {
            Ok(c) => send_fd(&broker, OwnedFd::from(c).as_fd()),
            Err(_) => broker.write_all(&[1]),
        };
        if sent.is_err() {
            return;
        }
    }
}

fn send_fd(sock: &impl AsFd, fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<()> {
    use rustix::net::{sendmsg, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::mem::MaybeUninit;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [fd];
    control.push(SendAncillaryMessage::ScmRights(&fds));
    let n = sendmsg(
        sock,
        &[std::io::IoSlice::new(&[0])],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    if n != 1 {
        return Err(std::io::Error::other("the broker socket took nothing"));
    }
    Ok(())
}

/// Ask the client at the other end of `broker` for a new connection to its
/// agent `index` (blocking).
pub fn broker_connect(broker: &impl AsFd, index: u32) -> std::io::Result<OwnedFd> {
    let mut sent = 0;
    let ask = index.to_be_bytes();
    while sent < ask.len() {
        sent += rustix::io::write(broker, &ask[sent..])?;
    }
    let mut byte = [0u8; 1];
    let got = velarx_sys::scm::recv(broker, &mut byte, 1, rustix::net::RecvFlags::empty())?;
    let fd = got.fds.into_iter().next();
    match (got.bytes, byte[0], fd) {
        (1, 0, Some(fd)) => Ok(fd),
        (0, _, _) => Err(std::io::Error::other("the client of the build went away")),
        _ => Err(std::io::Error::other(
            "the client could not connect to its agent",
        )),
    }
}

/// Where `build --output` writes the files of the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Extracted into a directory
    Dir(PathBuf),
    /// A tar, to a file or (none) the standard output
    Tar(Option<PathBuf>),
}

impl Output {
    /// Write the tar of the files of the image `reader` gives where the
    /// output says: a tar file, or a directory it is extracted into.  The
    /// standard output is the caller's.  `warn` is told of what is not
    /// written.
    pub fn write(
        &self,
        mut reader: impl Read,
        warn: &mut dyn FnMut(String),
    ) -> std::io::Result<()> {
        let named = |path: &Path, e: std::io::Error| {
            std::io::Error::new(e.kind(), format!("--output {}: {e}", path.display()))
        };
        match self {
            Output::Tar(None) => Err(std::io::Error::other(
                "--output: the standard output is not a place for this",
            )),
            Output::Tar(Some(path)) => {
                let mut file = std::fs::File::create(path).map_err(|e| named(path, e))?;
                std::io::copy(&mut reader, &mut file).map_err(|e| named(path, e))?;
                Ok(())
            }
            Output::Dir(dir) => {
                std::fs::create_dir_all(dir).map_err(|e| named(dir, e))?;
                let base = std::fs::File::open(dir).map_err(|e| named(dir, e))?;
                // (an image's setuid files are not made setuid in the
                // directory of the user who asked for the files)
                let opts = ExtractOptions {
                    overwrite_dir_non_dir: true,
                    mask_setid: true,
                    ..Default::default()
                };
                let skipped = extract_with(reader, base.as_fd(), &opts, &|_, _| Ok(()))
                    .map_err(|e| named(dir, e))?;
                for (rel, kind) in skipped {
                    let what = match kind {
                        // (an unprivileged user makes no device node, nor
                        // does buildah's local output)
                        tar::EntryType::Char | tar::EntryType::Block => "the device node",
                        tar::EntryType::Fifo => "the fifo",
                        tar::EntryType::Link => "the hard link",
                        _ => "the entry",
                    };
                    warn(format!(
                        "WARNING: --output: {what} {} is not written",
                        rel.display()
                    ));
                }
                Ok(())
            }
        }
    }
}

/// `--output`: `DIR`, `-`, `type=local,dest=DIR`, `type=tar,dest=FILE|-`.
pub fn parse_output(spec: &str) -> Result<Output, String> {
    if spec == "-" {
        return Ok(Output::Tar(None));
    }
    if !spec.contains('=') {
        return Ok(Output::Dir(PathBuf::from(spec)));
    }
    let (mut kind, mut dest) = (None, None);
    for token in spec.split(',') {
        match token.split_once('=') {
            Some(("type", v)) => kind = Some(v),
            Some(("dest", v)) => dest = Some(v),
            _ => {
                return Err(format!(
                    "invalid --output `{spec}`: type=local|tar,dest=PATH"
                ))
            }
        }
    }
    let dest = dest
        .filter(|d| !d.is_empty())
        .ok_or_else(|| format!("--output `{spec}` needs a dest"))?;
    match kind.unwrap_or("local") {
        "local" => Ok(Output::Dir(PathBuf::from(dest))),
        "tar" if dest == "-" => Ok(Output::Tar(None)),
        "tar" => Ok(Output::Tar(Some(PathBuf::from(dest)))),
        t => Err(format!(
            "failed to parse build output {spec:?}: invalid type {t:?} selected for build output options {spec:?}"
        )),
    }
}

/// The name a directory context has at the top of the upload.
pub fn upload_name(index: usize) -> String {
    format!(".velarx-context-{}-{index}", std::process::id())
}

/// Whether `name` is one [`upload_name`] makes (one component, nothing to
/// follow).
pub fn is_upload_name(name: &str) -> bool {
    name.starts_with(".velarx-context-") && !name.contains('/') && name != ".." && name != "."
}

/// A directory of a context exists and is one.
pub fn context_dir(path: &Path) -> Result<PathBuf, String> {
    let abs = path
        .canonicalize()
        .map_err(|e| format!("the build context {}: {e}", path.display()))?;
    if !abs.is_dir() {
        return Err(format!(
            "the build context {} is not a directory",
            path.display()
        ));
    }
    Ok(abs)
}

/// A build of the command line, as its client asks it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BuildImageRequest {
    /// Path to the Containerfile in the context
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dockerfile: Option<String>,
    /// The Containerfile is not in the directory of the context: the
    /// client added it to the tar as `dockerfile`.
    pub containerfile_outside: bool,
    /// The Containerfile is an http(s) URL the engine fetches (`-f URL`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containerfile_url: Option<String>,
    /// The context is a git repository or an URL the engine fetches: the
    /// upload is not read
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    /// Names for the built image
    pub tags: Vec<String>,
    pub build_args: std::collections::HashMap<String, String>,
    pub labels: std::collections::HashMap<String, String>,
    pub no_cache: bool,
    pub layers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
    pub all_platforms: bool,
    pub squash: bool,
    pub squash_all: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// `--allow`: the entitlements the build is allowed to use.
    pub allow: Vec<velarx_base::entitlement::Entitlement>,
    /// `--digest`: `sha256` or `sha512`, the digests of everything the build
    /// makes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub tls_verify: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pull: Option<String>,
    pub access: velarx_registry::auth::RegistryAccess,
    /// The client answers the questions of the build for credentials (of
    /// its auth file), one for each reference the build pulls.
    pub ask_credentials: bool,
    /// What the RUN steps take from the command line.
    pub run: crate::request::BuildRun,
    /// `--env`, `--unsetenv`, `--unsetlabel`: the final image.
    pub env: Vec<(String, String)>,
    pub unset_env: Vec<String>,
    pub unset_labels: Vec<String>,
    /// `--secret`: the secrets of `RUN --mount=type=secret`.
    pub secrets: Vec<crate::buildopts::BuildSecret>,
    /// `--build-context`: the named contexts.
    pub contexts: Vec<crate::buildopts::NamedContextRequest>,
    /// `--ssh`: the ids of the agents of the client, in the order the
    /// broker the call carries numbers them.
    pub ssh: Vec<String>,
    /// `--stdin`: the standard input of the client is the one of the RUN
    /// steps (the call carries a descriptor of it).
    pub stdin: bool,
    /// `--from`, `--retry`, the times, `--omit-history`...
    pub flags: crate::buildopts::BuildFlags,
}

impl Default for BuildImageRequest {
    fn default() -> Self {
        Self {
            dockerfile: None,
            containerfile_outside: false,
            containerfile_url: None,
            remote: None,
            tags: Vec::new(),
            build_args: Default::default(),
            labels: Default::default(),
            no_cache: false,
            layers: true,
            target: None,
            platform: None,
            manifest: None,
            all_platforms: false,
            squash: false,
            squash_all: false,
            network: None,
            allow: Vec::new(),
            digest: None,
            tls_verify: true,
            pull: None,
            access: Default::default(),
            ask_credentials: false,
            run: Default::default(),
            env: Vec::new(),
            unset_env: Vec::new(),
            unset_labels: Vec::new(),
            secrets: Vec::new(),
            contexts: Vec::new(),
            ssh: Vec::new(),
            stdin: false,
            flags: Default::default(),
        }
    }
}

impl BuildImageRequest {
    /// The spec of the build the engine takes, and the credentials (they
    /// cross in a pipe of their own).
    pub fn to_spec(&self) -> velarx_proto::buildspec::BuildSpec {
        use crate::buildopts::ContextSource;
        use base64::Engine as _;
        use velarx_base::entitlement::Entitlement;
        use velarx_proto::buildspec::{
            pairs, BuildClient, BuildContextKind, BuildContextSpec, BuildEntitlement, BuildPull,
            BuildSecretKind, BuildSecretSpec, BuildSpec,
        };
        let pull = match self.pull.as_deref().filter(|p| !p.is_empty()) {
            None => BuildPull::Missing,
            Some(p) => BuildPull::parse(p).unwrap_or(BuildPull::Missing),
        };
        BuildSpec {
            client: BuildClient::Cli,
            tags: self.tags.clone(),
            build_args: pairs(self.build_args.clone()),
            labels: pairs(self.labels.clone()),
            no_cache: self.no_cache,
            layers: self.layers,
            target: self.target.clone(),
            platform: self.platform.clone(),
            manifest: self.manifest.clone(),
            all_platforms: self.all_platforms,
            squash: self.squash,
            squash_all: self.squash_all,
            network: self.network.clone(),
            allow: self
                .allow
                .iter()
                .map(|a| match a {
                    Entitlement::NetworkHost => BuildEntitlement::NetworkHost,
                    Entitlement::SecurityInsecure => BuildEntitlement::SecurityInsecure,
                })
                .collect(),
            digest: self.digest.clone(),
            tls_verify: self.tls_verify,
            pull,
            ask_credentials: self.ask_credentials,
            run: self.run.clone(),
            env: pairs(self.env.clone()),
            unset_env: self.unset_env.clone(),
            unset_labels: self.unset_labels.clone(),
            secrets: self
                .secrets
                .iter()
                .map(|s| BuildSecretSpec {
                    id: s.id.clone(),
                    kind: BuildSecretKind::Value,
                    source: base64::engine::general_purpose::STANDARD.encode(&s.value),
                })
                .collect(),
            contexts: self
                .contexts
                .iter()
                .map(|c| BuildContextSpec {
                    name: c.name.clone(),
                    kind: match &c.source {
                        ContextSource::Upload(_) => BuildContextKind::Upload,
                        ContextSource::Image(_) => BuildContextKind::Image,
                        ContextSource::Url(_) => BuildContextKind::Url,
                    },
                    source: match &c.source {
                        ContextSource::Upload(s)
                        | ContextSource::Image(s)
                        | ContextSource::Url(s) => s.clone(),
                    },
                })
                .collect(),
            ssh: self.ssh.clone(),
            stdin: self.stdin,
            flags: self.flags.clone(),
            containerfile: self.dockerfile.clone(),
            containerfile_outside: self.containerfile_outside,
            containerfile_url: self.containerfile_url.clone(),
            remote: self.remote.clone(),
            ..Default::default()
        }
    }

    /// The request of the command line a spec of its own is.
    pub fn from_spec(
        spec: velarx_proto::buildspec::BuildSpec,
        access: velarx_registry::auth::RegistryAccess,
    ) -> Result<Self, String> {
        use crate::buildopts::{BuildSecret, ContextSource, NamedContextRequest};
        use base64::Engine as _;
        use velarx_base::entitlement::Entitlement;
        use velarx_proto::buildspec::{
            unpair, BuildContextKind, BuildEntitlement, BuildPull, BuildSecretKind,
        };
        // (the command line uploads its context and writes its outputs
        // itself: what only the routes say is refused, not dropped)
        if spec.local_dir.is_some()
            || spec.containerfile_host.is_some()
            || spec.output.is_some()
            || spec.http_proxy
        {
            return Err(
                "a directory or a file of the host, outputs and the proxy of the engine are not the command line's".into(),
            );
        }
        let mut secrets = Vec::new();
        for s in spec.secrets {
            if s.kind != BuildSecretKind::Value {
                return Err(format!(
                    "the secret {}: only its value is the command line's",
                    s.id
                ));
            }
            let value = base64::engine::general_purpose::STANDARD
                .decode(s.source)
                .map_err(|_| format!("the secret {}: not base64", s.id))?;
            secrets.push(BuildSecret { id: s.id, value });
        }
        let mut contexts = Vec::new();
        for c in spec.contexts {
            let source = match c.kind {
                BuildContextKind::Upload => ContextSource::Upload(c.source),
                BuildContextKind::Image => ContextSource::Image(c.source),
                BuildContextKind::Url => ContextSource::Url(c.source),
                BuildContextKind::Host => {
                    return Err(format!(
                        "the build context {}: only the upload, an image or a URL are the command line's",
                        c.name
                    ))
                }
            };
            contexts.push(NamedContextRequest {
                name: c.name,
                source,
            });
        }
        let allow = spec
            .allow
            .into_iter()
            .map(|a| match a {
                BuildEntitlement::NetworkHost => Entitlement::NetworkHost,
                BuildEntitlement::SecurityInsecure => Entitlement::SecurityInsecure,
            })
            .collect();
        Ok(Self {
            dockerfile: spec.containerfile,
            containerfile_outside: spec.containerfile_outside,
            containerfile_url: spec.containerfile_url,
            remote: spec.remote,
            tags: spec.tags,
            build_args: unpair(spec.build_args).collect(),
            labels: unpair(spec.labels).collect(),
            no_cache: spec.no_cache,
            layers: spec.layers,
            target: spec.target,
            platform: spec.platform,
            manifest: spec.manifest,
            all_platforms: spec.all_platforms,
            squash: spec.squash,
            squash_all: spec.squash_all,
            network: spec.network,
            allow,
            digest: spec.digest,
            tls_verify: spec.tls_verify,
            pull: Some(
                match spec.pull {
                    BuildPull::Missing => "missing",
                    BuildPull::Always => "always",
                    BuildPull::Newer => "newer",
                    BuildPull::Never => "never",
                }
                .to_string(),
            ),
            access,
            ask_credentials: spec.ask_credentials,
            run: spec.run,
            env: unpair(spec.env).collect(),
            unset_env: spec.unset_env,
            unset_labels: spec.unset_labels,
            secrets,
            contexts,
            ssh: spec.ssh,
            stdin: spec.stdin,
            flags: spec.flags,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_identity_label_follows_buildahs_rules() {
        let flags = |label, timestamp, epoch| BuildFlags {
            identity_label: label,
            timestamp,
            source_date_epoch: epoch,
            ..Default::default()
        };
        assert!(flags(None, None, None).identity());
        assert!(!flags(None, Some(0), None).identity());
        assert!(!flags(None, None, Some(5)).identity());
        assert!(flags(Some(true), Some(0), None).identity());
        assert!(flags(Some(true), None, Some(5)).identity());
        assert!(!flags(Some(false), None, None).identity());
    }

    #[test]
    fn a_directory_output_has_no_setuid_and_nothing_outside() {
        use std::os::unix::fs::PermissionsExt;
        let mut b = tar::Builder::new(Vec::new());
        let file = |b: &mut tar::Builder<Vec<u8>>, path: &str, mode, kind, link: &str| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            h.set_mode(mode);
            h.set_size(if kind == tar::EntryType::Regular {
                1
            } else {
                0
            });
            if !link.is_empty() {
                h.set_link_name(link).unwrap();
            }
            b.append_data(&mut h, path, &b"x"[..kind.is_file() as usize])
                .unwrap();
        };
        let reg = tar::EntryType::Regular;
        file(&mut b, "suid", 0o4755, reg, "");
        file(&mut b, "sgid", 0o2755, reg, "");
        file(&mut b, "esc", 0o777, tar::EntryType::Symlink, "../outside");
        file(&mut b, "esc/pwned", 0o644, reg, "");
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("out");
        // (the entry below the link is refused)
        assert!(Output::Dir(out.clone())
            .write(&b.into_inner().unwrap()[..], &mut |w| panic!("{w}"))
            .is_err());
        let mode = |n: &str| std::fs::metadata(out.join(n)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode("suid"), 0o755);
        assert_eq!(mode("sgid"), 0o755);
        assert!(!d.path().join("outside").exists());
        assert!(!d.path().join("pwned").exists());
    }

    /// What a directory output does not make is told: a device node, a
    /// fifo.
    #[test]
    fn a_directory_output_tells_what_it_does_not_write() {
        let mut b = tar::Builder::new(Vec::new());
        for (path, kind) in [
            ("dev/null", tar::EntryType::Char),
            ("fifo", tar::EntryType::Fifo),
            ("file", tar::EntryType::Regular),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            h.set_mode(0o644);
            h.set_size(0);
            b.append_data(&mut h, path, &b""[..]).unwrap();
        }
        let d = tempfile::tempdir().unwrap();
        let mut told = Vec::new();
        Output::Dir(d.path().to_path_buf())
            .write(&b.into_inner().unwrap()[..], &mut |w| told.push(w))
            .unwrap();
        assert_eq!(
            told,
            [
                "WARNING: --output: the device node dev/null is not written",
                "WARNING: --output: the fifo fifo is not written",
            ]
        );
        assert!(d.path().join("file").is_file());
        assert!(!d.path().join("dev/null").exists());
        assert!(!d.path().join("fifo").exists());
    }

    #[test]
    fn secrets_as_buildah_reads_them() {
        let has = |n: &str| n == "TOKEN";
        assert_eq!(
            parse_secret("id=TOKEN", &has).unwrap(),
            ("TOKEN".into(), SecretSource::Env("TOKEN".into()))
        );
        assert_eq!(
            parse_secret("id=a", &has).unwrap(),
            ("a".into(), SecretSource::File("a".into()))
        );
        assert_eq!(
            parse_secret("id=a,src=/f", &has).unwrap().1,
            SecretSource::File("/f".into())
        );
        assert_eq!(
            parse_secret("id=a,env=X", &has).unwrap().1,
            SecretSource::Env("X".into())
        );
        assert_eq!(
            parse_secret("id=a,src=X,type=env", &has).unwrap().1,
            SecretSource::Env("X".into())
        );
        for bad in ["src=x", "id=", "id=a,type=pipe", "id=a,what=1", "a"] {
            assert!(parse_secret(bad, &has).is_err(), "{bad}");
        }
        let s = read_secret("a", &SecretSource::Env("V".into()), &|_| Some("v".into())).unwrap();
        assert_eq!(s.value, b"v");
        assert!(!format!("{s:?}").contains("\"v\""));
        assert!(format!("{s:?}").contains("<redacted>"));
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<BuildSecret>(&json).unwrap(), s);
        assert!(read_secret("a", &SecretSource::Env("V".into()), &|_| None).is_err());
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("big"), vec![b'x'; MAX_SECRET as usize + 1]).unwrap();
        assert!(read_secret("a", &SecretSource::File(d.path().join("big")), &|_| None).is_err());
    }

    #[test]
    fn build_contexts_and_agents() {
        assert!(matches!(
            parse_build_context("a=docker-image://alpine").unwrap().1,
            ContextValue::Image(i) if i == "alpine"
        ));
        assert!(matches!(
            parse_build_context("a=https://x/y.tar").unwrap().1,
            ContextValue::Url(_)
        ));
        assert!(matches!(
            parse_build_context("a=../dir").unwrap().1,
            ContextValue::Dir(_)
        ));
        for bad in ["a", "=x", "a=", "a=ftp://x"] {
            assert!(parse_build_context(bad).is_err(), "{bad}");
        }
        for url in [
            "https://h/x.tar",
            "git://h/r",
            "git@h:r.git",
            "github.com/o/r",
        ] {
            assert!(is_remote_context(url), "{url}");
            assert!(parse_build_context(&format!("n={url}")).is_ok(), "{url}");
        }
        assert!(!is_remote_context("./github.com/o/r") && !is_remote_context("-"));
        assert!(is_remote_file("https://h/Containerfile") && !is_remote_file("git://h/x"));
        assert!(is_upload_name(&upload_name(3)));
        assert!(!is_upload_name("../x") && !is_upload_name(".velarx-context-1/x"));

        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("agent");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let env = |_: &str| Some(sock.to_string_lossy().into_owned());
        assert_eq!(
            parse_ssh("default", &env).unwrap(),
            ("default".into(), sock.clone())
        );
        let spec = format!("k={}", sock.display());
        assert_eq!(parse_ssh(&spec, &|_| None).unwrap().0, "k");
        std::fs::write(d.path().join("key"), "k").unwrap();
        let key = format!("k={}", d.path().join("key").display());
        assert!(parse_ssh(&key, &|_| None).unwrap_err().contains("ssh-add"));
        assert!(parse_ssh("default", &|_| None).is_err());

        // the broker gives a connection to the agent
        let (engine, client) = std::os::unix::net::UnixStream::pair().unwrap();
        let agents = vec![sock.clone()];
        let served = std::thread::spawn(move || serve_broker(client, &agents));
        let fd = broker_connect(&engine, 0).unwrap();
        let mut conn = std::os::unix::net::UnixStream::from(fd);
        let (mut accepted, _) = listener.accept().unwrap();
        conn.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        accepted.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        assert!(broker_connect(&engine, 7).is_err());
        drop(engine);
        served.join().unwrap();
    }
}

#[cfg(test)]
mod build_request_tests {
    use super::*;

    /// The remote build of the command line crosses as a spec: what it
    /// asks survives the way there and back.
    #[test]
    fn a_build_of_the_command_line_survives_its_spec() {
        use crate::buildopts::{BuildSecret, ContextSource, NamedContextRequest};
        let req = BuildImageRequest {
            dockerfile: Some("sub/Containerfile".into()),
            containerfile_outside: true,
            containerfile_url: Some("https://example.invalid/Containerfile".into()),
            remote: Some("https://example.invalid/r.git#main:sub".into()),
            tags: vec!["localhost/a:1".into()],
            build_args: [("A".to_string(), "1".to_string())].into(),
            labels: [("l".to_string(), "v".to_string())].into(),
            no_cache: true,
            layers: false,
            target: Some("t".into()),
            platform: Some("linux/amd64,linux/arm64".into()),
            manifest: Some("localhost/list".into()),
            all_platforms: true,
            squash: true,
            squash_all: true,
            network: Some("host".into()),
            allow: velarx_base::entitlement::Entitlement::ALL.to_vec(),
            digest: Some("sha512".into()),
            tls_verify: false,
            pull: Some("never".into()),
            access: Default::default(),
            ask_credentials: true,
            run: crate::request::BuildRun {
                volumes: vec!["/a:/b".into()],
                no_hosts: true,
                ..Default::default()
            },
            env: vec![("E".into(), "1".into())],
            unset_env: vec!["U".into()],
            unset_labels: vec!["L".into()],
            secrets: vec![BuildSecret {
                id: "s".into(),
                value: b"\x00hunter2".to_vec(),
            }],
            contexts: vec![
                NamedContextRequest {
                    name: "u".into(),
                    source: ContextSource::Upload("u".into()),
                },
                NamedContextRequest {
                    name: "i".into(),
                    source: ContextSource::Image("alpine".into()),
                },
                NamedContextRequest {
                    name: "r".into(),
                    source: ContextSource::Url("https://example.invalid/x.tar".into()),
                },
            ],
            ssh: vec!["default".into()],
            stdin: true,
            flags: crate::buildopts::BuildFlags {
                timestamp: Some(1),
                annotations: vec!["k=v".into()],
                ..Default::default()
            },
        };
        let spec = req.to_spec();
        let text = serde_json::to_string(&spec).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        let back =
            BuildImageRequest::from_spec(serde_json::from_str(&text).unwrap(), Default::default())
                .unwrap();
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(&req).unwrap()
        );
    }

    /// What only the routes say is refused, not dropped.
    #[test]
    fn a_spec_of_the_routes_is_not_one_of_the_command_line() {
        use velarx_proto::buildspec::{BuildOutput, BuildOutputKind, BuildSpec};
        for spec in [
            BuildSpec {
                local_dir: Some("/".into()),
                ..Default::default()
            },
            BuildSpec {
                containerfile_host: Some("/etc/passwd".into()),
                ..Default::default()
            },
            BuildSpec {
                output: Some(BuildOutput {
                    kind: BuildOutputKind::Dir,
                    path: "/o".into(),
                }),
                ..Default::default()
            },
            BuildSpec {
                http_proxy: true,
                ..Default::default()
            },
        ] {
            assert!(BuildImageRequest::from_spec(spec, Default::default()).is_err());
        }
        assert!(BuildImageRequest::from_spec(BuildSpec::default(), Default::default()).is_ok());
        // (an entitlement is one of those velarx has)
        assert!(serde_json::from_str::<BuildSpec>(r#"{"allow":["network_host"]}"#).is_ok());
        assert!(serde_json::from_str::<BuildSpec>(r#"{"allow":["device"]}"#).is_err());
    }
}
