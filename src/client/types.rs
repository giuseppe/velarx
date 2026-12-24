// SPDX-License-Identifier: Apache-2.0
use super::*;
use velarx_proto::workload::TransferStats;

/// How the engine pulls an image.
#[derive(Debug, Clone, Copy)]
pub struct PullOptions<'a> {
    /// Verify the TLS certificates of the registry (false also allows
    /// plain HTTP)
    pub tls_verify: bool,
    /// `OS/ARCH[/VARIANT]`
    pub platform: Option<&'a str>,
    /// Credentials and certificates of the client
    pub access: &'a RegistryAccess,
    /// How a pull that fails on the way is tried again
    pub retry: velarx_proto::retry::Retry,
    /// The fetchers of the pull, in the order they are asked (`--sources`);
    /// none: `[pull] sources`
    pub sources: Option<&'a [String]>,
}

/// How the engine pushes an image.
#[derive(Debug, Clone)]
pub struct PushImageRequest {
    /// Where to push; by default the name of the image
    pub destination: Option<String>,
    /// The instance of a manifest list to push, `OS[/ARCH[/VARIANT]]`
    /// (what is not given is this host's): a list is pushed whole by default
    pub platform: Option<String>,
    /// gzip, zstd:chunked or none; by default the layers keep theirs
    pub compression_format: Option<String>,
    /// The level of the layers compressed in `compression_format`
    pub compression_level: Option<i32>,
    /// Verify the TLS certificates of the registry (false also allows
    /// plain HTTP)
    pub tls_verify: bool,
    /// Credentials and certificates of the client
    pub access: RegistryAccess,
    /// How a push that fails on the way is tried again
    pub retry: velarx_proto::retry::Retry,
    /// Sign the manifests pushed with this key
    pub sign: Option<velarx_proto::workload::SigningKey>,
    /// The pushers of the push, in the order they are asked (`--sinks`);
    /// none: `[push] sinks`
    pub sinks: Option<Vec<String>>,
    /// `destination` is a path (`oci:`, `dir:`, `oci-archive:`): what this
    /// client opened for it, a directory or a file open for writing
    pub destination_fd: Option<std::sync::Arc<std::os::fd::OwnedFd>>,
}

/// What a pull pulled: podman's id of the image, and what the pull fetched
/// from where.
#[derive(Debug)]
pub struct PullResponse {
    pub id: String,
    pub stats: Option<TransferStats>,
}

#[derive(Debug, Serialize, serde::Deserialize)]
pub struct IdResponse {
    pub id: String,
}

/// The status of a command run in a container (its output went to the
/// writers of the call as it came).
#[derive(Debug, Default, Serialize, serde::Deserialize)]
pub struct ExecResponse {
    pub exit_code: i32,
    /// `--detach`: the ID of the exec session, as podman prints it
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
}

#[derive(Debug, Serialize, serde::Deserialize)]
pub struct PruneContainersResponse {
    pub containers_deleted: Vec<String>,
    pub space_reclaimed: u64,
}

/// A container started for a client that attaches (`ContainerAttach` with
/// `start`).
#[derive(Debug, Serialize, serde::Deserialize)]
pub struct StartedContainer {
    pub id: String,
}

/// A command to run in a container.
#[derive(Debug, Default, Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ExecParams {
    pub command: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: Option<String>,
    pub user: Option<String>,
    pub tty: bool,
    pub privileged: bool,
    /// The command takes input
    pub stdin: bool,
    /// The keys that detach from a command with a terminal
    pub detach_keys: Option<String>,
    /// Kill the command after this many seconds
    pub timeout: Option<u64>,
    /// Do not wait for the command
    pub detach: bool,
}

/// What `search` asks of the registries.
#[derive(Debug, Clone, Default)]
pub struct SearchRequest {
    /// `REGISTRY/TERM`, or a term for the unqualified-search registries
    pub term: String,
    /// The results of each registry (0: 25)
    pub limit: u32,
    /// `stars=N`, `is-official`, `is-automated`
    pub filters: Vec<String>,
    /// The tags of the repository `term` names instead
    pub list_tags: bool,
    /// None: what registries.conf says
    pub tls_verify: Option<bool>,
    pub access: RegistryAccess,
}

pub use velarx_proto::engine::SearchHit;
pub use velarx_wire::buildopts::BuildImageRequest;

#[derive(Debug, Clone, Default)]
pub struct CommitContainerRequest {
    /// Container ID or name
    pub container: String,
    /// Image name (`repository[:tag]`)
    pub image: Option<String>,
    /// Author name
    pub author: Option<String>,
    /// Commit message
    pub message: Option<String>,
    /// Dockerfile instructions to apply
    pub changes: Vec<String>,
    /// Pause container during commit
    pub pause: bool,
    /// `sha256` or `sha512`: the digests of the new image (none: those of
    /// the image of the container)
    pub digest: Option<String>,
    /// Add the volumes of the container to the configuration
    pub include_volumes: bool,
    /// One layer for the whole image, those of its base too
    pub squash: bool,
    /// Settings merged into the configuration of the image (a Docker
    /// container config, `commit --config`)
    pub override_config: Option<serde_json::Value>,
}

/// A changed path: `Kind` is 0 (changed), 1 (added) or 2 (deleted).
#[derive(Debug, Serialize, serde::Deserialize)]
pub struct FileChange {
    #[serde(rename = "Path")]
    pub path: String,
    #[serde(rename = "Kind")]
    pub kind: u8,
}

impl FileChange {
    /// The letter `podman diff` shows.
    pub fn letter(&self) -> char {
        match self.kind {
            0 => 'C',
            1 => 'A',
            _ => 'D',
        }
    }
}

/// podman's stat of a path of a container.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ArchiveStat {
    #[serde(rename = "linkTarget", default)]
    pub link_target: String,
    #[serde(rename = "isDir", default)]
    pub is_dir: bool,
}
