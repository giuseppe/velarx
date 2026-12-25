// SPDX-License-Identifier: Apache-2.0
//! What a build asks of the engine, and the only way it reaches it: the
//! images of the store and their files, the registries, the holds and the
//! build cache, the commits, and the containers of its steps.  Each method
//! is an operation of the engine on owned data and descriptors, which the
//! engine's own services make (`EngineBackend`) and a client of the engine
//! can make as well.

use super::{BuildResult, Cancel, CreateContainerRequest, TransferProgress};
use std::io::Write;
use std::path::PathBuf;
use tokio::sync::mpsc;
use velarx_archive::dirtar;
use velarx_proto::buildwork::UrlFetched;
use velarx_proto::buildwork::{LayerCommit, Walk};
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::ImageError;

type ImageResult<T> = Result<T, ImageError>;

/// Why the download of a URL failed.
#[derive(Debug)]
pub enum UrlError {
    /// The body is longer than the limit (in bytes).
    TooLarge(u64),
    Failed(String),
}

impl std::fmt::Display for UrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UrlError::TooLarge(limit) => write!(f, "larger than {limit} bytes"),
            UrlError::Failed(m) => f.write_str(m),
        }
    }
}

/// The parent of a step on no image (a stage from scratch), in the build
/// cache.
pub const SCRATCH: &str = "scratch";

/// An image of the store, as a build reads it.
#[derive(Debug, Clone)]
pub struct ImageMeta {
    pub id: String,
    pub manifest_digest: Digest,
    pub config_digest: Digest,
    pub manifest: String,
    pub config: String,
    pub created_at: String,
}

/// What a pull of a build asks.
#[derive(Debug, Clone)]
pub struct PullOptions {
    /// `false` for `--tls-verify=false`
    pub tls_verify: bool,
    /// `OS/ARCH[/VARIANT]` of the image to pull from an index
    pub platform: Option<String>,
    /// The credentials and certificates of the build
    pub access: velarx_registry::auth::RegistryAccess,
    /// How a pull that fails on the way is tried again (`--retry`)
    pub retry: velarx_proto::retry::Retry,
    /// The hold of the build that pins the image as it is pulled (or
    /// found)
    pub hold: Option<String>,
}

/// The hold of a build: the images pinned in it ([`BuildBackend::pin`], a
/// pull, a commit) and the containers made for it stay while it lives.  It
/// is the locked descriptor of its directory, which this process keeps
/// (and gives to no other: it is opened close-on-exec); it ends with
/// [`BuildBackend::release`], or when this process does, however it ends.
pub struct BuildHold {
    name: String,
    fd: std::os::fd::OwnedFd,
}

impl BuildHold {
    pub fn new(name: String, fd: std::os::fd::OwnedFd) -> Self {
        Self { name, fd }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The descriptor, for the engine to let it go.
    pub fn into_fd(self) -> std::os::fd::OwnedFd {
        self.fd
    }
}

/// What the layer of a commit is made of.
#[derive(Debug, Clone)]
pub enum LayerChanges {
    /// A directory the build filled, read with the walk of the commit.
    Dir(PathBuf),
    /// The writable layer of the build container of this id, read by the
    /// engine: of the walk of the commit it takes the paths to leave out
    /// (`exclude`, added to its own), `root` and `mtime`.
    Container(String),
}

/// A commit of a build: what goes in the image besides its files, where
/// the progress of its layer goes, and what stops it.
pub struct Commit {
    pub spec: LayerCommit,
    pub progress: Option<mpsc::Sender<TransferProgress>>,
    pub cancel: Cancel,
}

/// The changes of a build container as a directory in the overlay's form
/// (whiteouts, opaque directories), and how to read it.
pub struct ChangesDir {
    /// The directory, opened by the engine
    pub dir: rustix::fd::OwnedFd,
    pub walk: dirtar::Options,
}

/// How the step of a build container ended.
pub struct StepEnd {
    pub code: i32,
    /// It was killed because the build was cancelled.
    pub killed: bool,
}

/// What a file of an image is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Dir,
    Reg,
    Symlink,
    /// A device, a fifo, a socket
    Other,
}

/// What the tree of an image says of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub kind: FileKind,
    /// The permissions and the special bits
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Seconds since the epoch
    pub mtime: i64,
    /// The target of a link
    pub link: Option<String>,
}

/// The tree of the files of an image, what it says of each (no file is
/// read): the nodes are numbers of this tree.
pub trait ImageTree: Send + Sync {
    /// The node of the root directory.
    fn root(&self) -> usize;

    /// The node `name` in the directory `dir`, no link followed.
    fn lookup(&self, dir: usize, name: &str) -> Option<usize>;

    /// What the tree has of `node`.
    fn entry(&self, node: usize) -> Option<FileEntry>;

    /// The names in the directory `dir`, sorted.
    fn names(&self, dir: usize) -> Vec<String>;

    /// The node at `path`, without following links (none for a path that
    /// goes up).
    fn resolve(&self, path: &str) -> Option<usize> {
        let mut node = self.root();
        for c in path.split('/') {
            match c {
                "" | "." => {}
                ".." => return None,
                c => node = self.lookup(node, c)?,
            }
        }
        Some(node)
    }
}

/// The files of an image, read-only; they stay in the store while this
/// lives.  Its methods block (they read the files).
pub trait ImageFiles: Send {
    fn tree(&self) -> &dyn ImageTree;

    /// Whether `path` (links followed inside the image) is a directory.
    fn is_dir(&self, path: &str) -> std::io::Result<bool>;

    /// The file `path` (links followed inside the image), at most `limit`
    /// bytes of it.
    fn read_file(&self, path: &str, limit: u64) -> std::io::Result<String>;

    /// A tar of `paths` (links followed inside the image), the n-th under
    /// the name `n`, written to `out`.
    fn archive(&self, paths: &[String], out: &mut dyn Write) -> std::io::Result<()>;
}

/// What a build asks of the engine.
#[async_trait::async_trait]
pub trait BuildBackend: Send + Sync {
    // The images of the store.

    /// The image `reference` (a name or an id).
    async fn image(&self, reference: &str) -> ImageResult<ImageMeta>;

    /// The id of the image `name` as the clients are told it, or why it is
    /// not one.
    async fn image_id(&self, name: &str) -> Result<String, String>;

    /// The one fully qualified name a short name stands for.
    async fn qualify(&self, reference: &str) -> ImageResult<String>;

    /// The scopes (`registry`, `registry/repository`) whose credentials a
    /// pull (a push) of `reference` uses.
    async fn credential_scopes(&self, reference: &str, push: bool) -> ImageResult<Vec<String>>;

    /// The algorithm of the digests of a new image: `requested`, else the
    /// configured one; an error if the store cannot take images of it.
    async fn creation_algorithm(&self, requested: Option<&str>) -> ImageResult<Algorithm>;

    /// Give the image `id` the name `name` (`localhost/` without a
    /// registry): the full name.
    async fn tag(&self, id: &str, name: &str) -> ImageResult<String>;

    /// Remove the image `id` (its names too).
    async fn remove_image(&self, id: &str) -> ImageResult<()>;

    /// The metadata of the files of the image `image` (none: an empty
    /// tree).
    async fn image_tree(&self, image: Option<&str>) -> BuildResult<Box<dyn ImageTree>>;

    /// The files of the image `image` (none: an empty tree).
    async fn image_files(&self, image: Option<&str>) -> BuildResult<Box<dyn ImageFiles>>;

    // The holds of the builds.

    /// A new hold, which pins nothing yet.
    async fn hold(&self) -> ImageResult<BuildHold>;

    /// End the hold `hold`: the containers made for it go, then it does.
    async fn release(&self, hold: BuildHold) -> ImageResult<()>;

    /// The image `reference` (a name or an id) pinned in the hold `hold`
    /// as it is looked up: its id, or none if there is no such image.
    async fn pin(&self, hold: &str, reference: &str) -> ImageResult<Option<String>>;

    // The build cache.

    /// The image of the step `key` on `parent` (an image id or
    /// [`SCRATCH`]), pinned in the hold `hold`.
    async fn cache_get(&self, hold: &str, parent: &str, key: &str) -> ImageResult<Option<String>>;

    /// Record `id` (pinned in the hold `hold`) as the image of the step
    /// `key` on `parent`.
    async fn cache_put(&self, hold: &str, parent: &str, key: &str, id: &str) -> ImageResult<()>;

    /// Remove the images of the build cache nothing uses: their ids and
    /// the bytes of their layers.
    async fn prune_cache(&self) -> ImageResult<(Vec<String>, u64)>;

    // Commits.

    /// Commit `changes` (none: the configuration only) on top of the parent
    /// the commit names (none: an image of its own): the id of the new
    /// image.
    async fn commit(&self, changes: Option<LayerChanges>, commit: Commit) -> BuildResult<String>;

    /// The changes of the build container `id` as a directory, read as
    /// `walk` says ([`LayerChanges::Container`]); none if it has no
    /// writable layer.
    async fn changes_dir(&self, id: &str, walk: &Walk) -> BuildResult<Option<ChangesDir>>;

    // Manifest lists.

    /// The id of the manifest list `name`, if there is one.
    async fn manifest_lookup(&self, name: &str) -> ImageResult<Option<String>>;

    /// A new manifest list `name` of `algorithm`: its id.
    async fn manifest_create(&self, name: &str, algorithm: Algorithm) -> ImageResult<String>;

    /// Add the image `id` to the list `list`, as the image of `platform`.
    async fn manifest_add(
        &self,
        list: &str,
        id: &str,
        platform: Option<&velarx_registry::platform::Platform>,
    ) -> ImageResult<()>;

    // Registries.

    /// Pull `reference`, its progress sent to `progress`: the id of the
    /// image in the store, as [`image`](Self::image) has it.
    async fn pull(
        &self,
        reference: &str,
        opts: &PullOptions,
        progress: mpsc::Sender<TransferProgress>,
    ) -> ImageResult<String>;

    /// The digest of the manifest the registry has for `reference`.
    async fn remote_digest(&self, reference: &str, opts: &PullOptions) -> ImageResult<Digest>;

    /// The manifest (or index) the registry has for `reference`.
    async fn remote_manifest(
        &self,
        reference: &str,
        tls_verify: bool,
        access: &velarx_registry::auth::RegistryAccess,
    ) -> ImageResult<serde_json::Value>;

    /// Push the image `id` to `destination`.
    async fn push(
        &self,
        id: &str,
        destination: &str,
        tls_verify: bool,
        access: velarx_registry::auth::RegistryAccess,
    ) -> ImageResult<()>;

    /// The body of `url`, at most `limit` bytes, given to `sink` as it
    /// comes.
    async fn fetch_url(
        &self,
        url: &str,
        limit: u64,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) -> std::io::Result<()> + Send),
    ) -> Result<UrlFetched, UrlError>;

    // The containers of the steps.

    /// Create a container: its id.
    async fn create_container(&self, req: CreateContainerRequest) -> BuildResult<String>;

    /// Start the container `id` attached and wait for its end: what it
    /// writes goes to `output` (true for its standard error), `input` is
    /// its standard input (none: it reads nothing), and `cancel` kills it.
    async fn run_attached(
        &self,
        id: &str,
        input: Option<mpsc::Receiver<Vec<u8>>>,
        output: mpsc::Sender<(bool, Vec<u8>)>,
        cancel: Cancel,
    ) -> BuildResult<StepEnd>;

    /// Remove the container `id`, running or not.
    async fn remove_container(&self, id: &str) -> BuildResult<()>;

    /// The id mappings of the user namespace of the container `id` (uids,
    /// gids).
    async fn container_id_maps(
        &self,
        id: &str,
    ) -> BuildResult<(
        Vec<velarx_proto::pod::IdMapping>,
        Vec<velarx_proto::pod::IdMapping>,
    )>;

    /// The directory of the builds of this process on a tmpfs: the secrets
    /// and agent sockets of the steps.
    fn run_dir(&self) -> PathBuf;
}
