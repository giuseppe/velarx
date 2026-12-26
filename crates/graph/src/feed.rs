// SPDX-License-Identifier: Apache-2.0
//! The pull of the engine: what the engine fetches ([`PullFeed`], the
//! network side), where the bytes go ([`Incoming`], the staging session of
//! the pull), and the pull itself ([`pull()`]).
//!
//! The engine owns the network (the registry, the peers and the sources, the
//! merge of the ranges of a request by their cost, the decompression and the
//! checks of every chunk against the digests of the table of contents), the
//! verification and the identity of every layer.  The store is small: it
//! says what it holds ([`StoreHeld`]: whole files, asked one by one as the
//! plan of a layer is made), and it takes what the engine put in its hands.
//!
//! The flow of [`pull()`]:
//!
//! 1. the engine opens the staging session of the pull in its staging
//!    directory and begins the feed ([`PullFeed::begin`]: the engine holds a
//!    hold on it while it lives);
//! 2. it asks the feed for each layer ([`PullFeed::fetch`], at most
//!    [`PullFeed::parallel`] at a time): the feed plans what the store lacks,
//!    merges the ranges, fetches, verifies and gives the bytes to the
//!    session; what it returns is the layer pulled and verified
//!    ([`LayerDone`]);
//! 3. the feed ends ([`PullFeed::finish`]: the helpers of the engine that
//!    handled what the registry sent are gone, and the engine holds the
//!    store for the commit);
//! 4. the session verifies every file it staged and knows what each is to be
//!    named by, naming nothing yet;
//! 5. the engine's check sees the layers ([`Check`]): it computes the
//!    identity of each (`velarx_fuse::layer_erofs`), checks the manifest
//!    against it and makes the images; a pull it refuses leaves nothing in
//!    the store;
//! 6. the engine makes the pull durable with two barriers, a `syncfs` of the
//!    staging before the links and one of the store after it took the files
//!    (never more): it links each verified file, by the descriptor it
//!    measured, into the `put/` directory of the session, writes the tables of
//!    contents and the tar-splits, and gives `put/` and the images to the
//!    store ([`crate::LayerStore::put`]), which links the files into its own
//!    by name and writes the images; then one [`crate::LayerStore::sync`].
//!
//! All the layers of the image are in the pull, those the store has marked
//! ([`FeedLayer::stored`]): which layers the store has is the engine's
//! question to it (`has_layers`).

use crate::images::{write_layer_images_in, Durable, NewLayer};
use crate::{DriverErrorKind, LayerArtifact, LayerStore, Synced};
use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{info, warn};
use velarx_base::sync::Locked;
use velarx_content::pull::net::Net;
use velarx_content::pull::session::{Held, Session};
pub use velarx_content::pull::LayerDone;
use velarx_content::pull::{self, Have, ImageBudget, Limits, PullCtx};
use velarx_db::Database;
use velarx_storage::{FileStore, VerityMode};
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::{ImageError, ImageResult, LayerKey, OciDescriptor};

/// A layer the pull is to bring into the store.
#[derive(Debug, Clone)]
pub struct FeedLayer {
    /// The key the engine looks the layer up by: what its descriptor asks
    /// for.
    pub key: LayerKey,
    /// The descriptor of its blob in the manifest.
    pub descriptor: OciDescriptor,
    /// The diff id the configuration of the image says it has.
    pub diff_id: Digest,
    /// The OCI ChainID of the layer as the top of its image's stack
    /// (`velarx_types::chain_ids`), the engine's: composefs keys layers on
    /// their content and ignores it.
    pub chain_id: Digest,
    /// The chain id of the layer below it in the image, none for the first:
    /// the one the layer is made on.
    pub parent: Option<Digest>,
    /// The store already has the layer (`LayerStore::has_layers`): it is
    /// in the list so that every layer knows its parent when only some are
    /// missing, and nothing of it is fetched.
    pub stored: bool,
}

/// What the feed receives a pull in: what is wanted, and where the bytes go.
pub trait Incoming: Send + Sync {
    /// Whether the store lacks the file known by `key` (the fs-verity digest
    /// of its content as the table of contents gives it, or the hash of its
    /// content), of `size` bytes: the feed fetches what is wanted, and only
    /// that.  Called on a thread that may block, each time the plan of a
    /// layer meets a file (a file only a read-only store has is copied from
    /// it to say it is held).
    fn wants(&self, key: &str, size: u64) -> std::io::Result<bool>;

    /// The id of this pull: what the engine's hold on it is named by, the
    /// name of its staging session (`pull-` and a v4 UUID).
    fn pull_id(&self) -> String;

    /// Where the bytes of the files go: the staging session, whose files are
    /// named by what they are known by and linked into `put/` at the commit.
    fn sink(&self) -> &Arc<Session>;
}

/// The [`Incoming`] of a pull: it wants
/// what the session does not hold whole (`Session::holds`: the store, or what
/// an earlier layer of the pull staged), and the bytes go to the session.
pub struct SessionIncoming(Arc<Session>);

impl SessionIncoming {
    pub fn of(session: Arc<Session>) -> Arc<dyn Incoming> {
        Arc::new(Self(session))
    }
}

impl Incoming for SessionIncoming {
    fn wants(&self, key: &str, size: u64) -> std::io::Result<bool> {
        self.0.holds(key, size).map(|held| !held)
    }

    fn pull_id(&self) -> String {
        self.0.name()
    }

    fn sink(&self) -> &Arc<Session> {
        &self.0
    }
}

/// What the engine fetches from during a pull.
#[async_trait]
pub trait PullFeed: Send + Sync {
    /// The pull opened its session `into`: the engine takes what it holds
    /// for a pull (the hold, named by [`Incoming::pull_id`], that pins the
    /// layers and keeps the staging directory from a sweep).  Before any other
    /// call.  A feed that cannot receive the bytes in `into` refuses here,
    /// naming the reason.
    async fn begin(&self, into: &Arc<dyn Incoming>) -> ImageResult<()>;

    /// How many layers the pull asks for at the same time.
    fn parallel(&self) -> usize;

    /// Fetch what `into` wants of a layer: the engine plans it, merges the
    /// ranges by cost, fetches from the sources and peers first, checks every
    /// chunk, writes the files into `into`, and checks the layer against its
    /// diff id.  The layer is never fetched twice by one pull.
    async fn fetch(&self, layer: &FeedLayer, into: &Arc<dyn Incoming>) -> ImageResult<LayerDone>;

    /// The pull asked for every layer: the engine's helpers are stopped
    /// before the files are named by what they hold, and the engine takes
    /// the store for the commit.
    async fn finish(&self) -> ImageResult<()>;

    /// The pull is over, whatever the way it ended: the feed lets go of the
    /// pull (the staging session goes with its last holder).
    fn end(&self);
}

/// What the engine makes of the layers it pulled, and gives the store to
/// write: the identity of each layer (made from its table of contents) and
/// the image it made it from.
#[derive(Default)]
pub struct Identities {
    pub artifacts: HashMap<LayerKey, LayerArtifact>,
    /// The EROFS image of a layer, as the identity digests it: the store
    /// writes these, never building them: the engine made one for every layer
    /// it pulled.
    pub images: HashMap<LayerKey, MadeImage>,
}

/// The EROFS image of a layer the engine made, for the store to write.
pub struct MadeImage {
    pub image: ImageBytes,
    /// Its stubs, by fs-verity digest (`erofs_tree::write_index`).
    pub index: Vec<u8>,
}

/// Where the bytes of an image are: in memory (an image of the table of
/// contents alone), or in the file with no name it was written to once (an
/// image that holds files, as big as they are).
pub enum ImageBytes {
    Memory(Vec<u8>),
    File(std::fs::File),
}

impl ImageBytes {
    /// Write the image to `to`, from its start.
    pub fn write_to(&self, mut to: &std::fs::File) -> std::io::Result<()> {
        use std::io::Write;
        match self {
            ImageBytes::Memory(bytes) => to.write_all(bytes),
            ImageBytes::File(file) => {
                let len = file.metadata()?.len();
                velarx_storage::copy_region(file, 0, to, 0, len, || Ok(()))
            }
        }
    }
}

impl From<velarx_fuse::layer_erofs::LayerImage> for MadeImage {
    fn from(made: velarx_fuse::layer_erofs::LayerImage) -> Self {
        MadeImage {
            image: ImageBytes::Memory(made.image),
            index: made.index,
        }
    }
}

/// The engine's check of a pull, run after every layer is staged and
/// verified and **before anything is named** (on a thread that may block): it
/// sees the layers, may refuse the pull (nothing of it is visible then: a
/// refusal is never an orphan commit), and makes the identities and the
/// images.  The second argument opens the file of an object of the layers by
/// its fs-verity digest (the files of the pull are not linked yet).  What
/// else it concluded of the pull goes back as `R`.
pub type Check<R> = Box<
    dyn FnOnce(
            &mut Vec<LayerDone>,
            &(dyn Fn(&str) -> std::io::Result<std::fs::File> + Sync),
        ) -> ImageResult<Settlement<R>>
        + Send,
>;

/// How the EROFS image of a layer was made as for the files it holds
/// itself: the threshold and the extent of each file, which the engine
/// records with the image (`layers.inline`, `inlined_files`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inlining {
    pub threshold: i64,
    pub files: Vec<velarx_db::InlinedFile>,
}

/// What the engine's check concluded of the image.
pub struct Checked {
    /// The key of each layer of the image (a layer whose table of contents
    /// could not be used is the layer of its blob).
    pub layer_keys: Vec<LayerKey>,
    /// The merged EROFS of a complete image.
    pub merged_id: Option<(Algorithm, String)>,
    /// The images of the layers the store had.
    pub stored_erofs: HashMap<LayerKey, Option<String>>,
    /// The identity of each layer pulled, as the engine made it: what the
    /// store records is checked against it.
    pub ours: HashMap<LayerKey, LayerArtifact>,
    /// How each of those images holds files itself.
    pub inlining: HashMap<LayerKey, Inlining>,
}

/// What the engine's check gives back: the identities and the images for
/// the store, and what the engine concluded of the pull.
pub struct Settlement<R> {
    pub identities: Identities,
    /// The files, by fs-verity digest, that the images of the layers hold
    /// and no layer needs as an object: the pull stages them to write the
    /// images and the commit leaves them out of the store.
    pub held: HashSet<String>,
    pub checked: R,
}

/// What [`pull()`] gives back.
pub struct Pulled<R> {
    /// The layers pulled, in the order they were completed.
    pub layers: Vec<LayerDone>,
    /// The identity of each, as the engine made it.
    pub artifacts: HashMap<LayerKey, LayerArtifact>,
    /// What the engine's check concluded.
    pub checked: R,
    /// Where the store made the layers durable (what its sync said).
    pub synced: Synced,
}

/// The progress a [`ContentFeed`] reports for a layer.
pub type ProgressFn = Arc<dyn Fn(&FeedLayer, u64) + Send + Sync>;
/// The call when a layer is done.
pub type CompleteFn = Arc<dyn Fn(&FeedLayer, &LayerDone) + Send + Sync>;

/// The feed of the engine's pull code (`velarx_content::pull`): the layers
/// come from the fetchers of the pull, by the registry's ranges when they are
/// chunked, or were made here (a build) and are given with
/// [`ContentFeed::made`].
pub struct ContentFeed {
    net: Net,
    db: Database,
    limits: Limits,
    /// The fetcher that brings the files of layers with a table
    /// of contents
    staged: Option<Arc<pull::staged_fetch::StagedFetch>>,
    lazy: bool,
    progress: Option<(u64, ProgressFn)>,
    complete: Option<CompleteFn>,
    /// The context of the pull, made when it begins and dropped
    /// when it ends
    ctx: Mutex<Option<PullCtx>>,
    /// The metadata of the lazy layers the engine accepted before the pull
    /// began, by the digest of their blob: the `fetch` of the layer uses it
    lazy_found: Mutex<HashMap<String, pull::lazy::Found>>,
    /// The layers read whole, by the digest of their blob: their files wait in a spool for
    /// the fetches of the files the store lacks
    spooled: Mutex<HashMap<String, Arc<Spooled>>>,
}

/// A layer a build made, read once as it was made: what the engine made of
/// it and the session its files wait in.
struct Spooled {
    ingested: pull::stream::Ingested,
    /// The key and size of each file with content, once each
    keys: Vec<(String, u64)>,
    /// The session the layer was made in: a pull takes the staged files from
    /// it
    made: Arc<Session>,
}

impl Spooled {
    fn of(ingested: pull::stream::Ingested, made: Arc<Session>) -> Self {
        let mut seen = HashSet::new();
        let keys = ingested
            .files
            .iter()
            .filter(|f| seen.insert(f.digest.as_str()))
            .map(|f| (f.digest.clone(), f.size))
            .collect();
        Self {
            ingested,
            keys,
            made,
        }
    }
}

impl ContentFeed {
    pub fn new(net: Net, db: Database, limits: Limits) -> Self {
        Self::with_spooled(net, db, limits, HashMap::new())
    }

    /// A feed of the layers a build made, each read once as it was made
    /// (its files are moved into the session of the pull, which commits them
    /// with the others).
    pub fn made(db: Database, limits: Limits, made: &[Arc<pull::Made>]) -> Self {
        let spooled = made
            .iter()
            .map(|m| {
                (
                    m.ingested.diff_id.to_string(),
                    Arc::new(Spooled::of(m.ingested.clone(), m.session.clone())),
                )
            })
            .collect();
        Self::with_spooled(Net::offline(), db, limits, spooled)
    }

    fn with_spooled(
        net: Net,
        db: Database,
        limits: Limits,
        spooled: HashMap<String, Arc<Spooled>>,
    ) -> Self {
        Self {
            net,
            db,
            limits,
            staged: None,
            lazy: false,
            progress: None,
            complete: None,
            ctx: Mutex::new(None),
            lazy_found: Mutex::default(),
            spooled: Mutex::new(spooled),
        }
    }

    /// The files of the layers with a table of contents come from the
    /// fetcher of `staged` (an eager pull).
    pub fn with_staged(mut self, staged: Arc<pull::staged_fetch::StagedFetch>) -> Self {
        self.staged = Some(staged);
        self
    }

    /// The lazy layers the engine accepted before the pull began (the
    /// metadata of each, verified), by the digest of the blob: not fetched
    /// again.
    pub fn with_lazy_found(self, found: HashMap<String, pull::lazy::Found>) -> Self {
        self.lazy_found.locked().extend(found);
        self
    }

    /// Pull the chunked layers lazily: only their metadata (the files come on
    /// demand).
    pub fn lazy(mut self, lazy: bool) -> Self {
        self.lazy = lazy;
        self
    }

    /// `progress` gets the compressed bytes a layer fetched, each time it
    /// has `step` more, and `complete` the layer when it is done.
    pub fn with_progress(mut self, step: u64, progress: ProgressFn, complete: CompleteFn) -> Self {
        self.progress = Some((step, progress));
        self.complete = Some(complete);
        self
    }

    /// The files of a layer a build made: moved from the session it was made
    /// in into the session of the pull, no copy.
    async fn fetch_spooled(
        &self,
        ctx: &PullCtx,
        layer: &FeedLayer,
        held: Arc<Spooled>,
    ) -> ImageResult<LayerDone> {
        let (made, sink, keys) = (held.made.clone(), ctx.sink.clone(), held.keys.clone());
        let (files, bytes) = tokio::task::spawn_blocking(move || -> ImageResult<(u64, u64)> {
            let keep: HashSet<&str> = keys.iter().map(|(k, _)| k.as_str()).collect();
            let moved: HashSet<String> = made.transfer_into(&sink, &keep)?.into_iter().collect();
            let bytes = keys
                .iter()
                .filter(|(k, _)| moved.contains(k))
                .map(|(_, s)| s)
                .sum();
            Ok((moved.len() as u64, bytes))
        })
        .await
        .map_err(|e| ImageError::Layer(format!("the transfer of the files: {e}")))??;
        let total: u64 = held.keys.iter().map(|(_, s)| s).sum();
        // (what the layer read whole is: its table of contents and tar-split
        // are shared with the spool, not copied; the stage records the
        // layer from it)
        let ingested = held.ingested.clone();
        let mut done = pull::whole_done(&layer.descriptor, ingested);
        done.blob_checked = true;
        done.report = pull::LayerReport {
            fetched_bytes: bytes,
            fetched_files: files,
            reused_bytes: total.saturating_sub(bytes),
            reused_files: (held.keys.len() as u64).saturating_sub(files),
            ..done.report
        };
        Ok(done)
    }

    /// The progress callback of a layer: the engine's, told each time it has
    /// `step` more compressed bytes.
    fn reporter(&self, layer: &FeedLayer) -> Arc<dyn Fn(u64) + Send + Sync> {
        match &self.progress {
            Some((step, progress)) => {
                let (step, progress, layer, last) = (
                    *step,
                    progress.clone(),
                    layer.clone(),
                    Arc::new(AtomicU64::new(0)),
                );
                Arc::new(move |n: u64| {
                    let prev = last.load(Ordering::Relaxed);
                    if n >= prev + step
                        && last
                            .compare_exchange(prev, n, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                    {
                        progress(&layer, n);
                    }
                })
            }
            None => Arc::new(|_| {}),
        }
    }

    fn context(&self) -> ImageResult<PullCtx> {
        self.ctx
            .locked()
            .clone()
            .ok_or_else(|| ImageError::Storage("the pull was not begun".into()))
    }
}

#[async_trait]
impl PullFeed for ContentFeed {
    async fn begin(&self, into: &Arc<dyn Incoming>) -> ImageResult<()> {
        let sink = into.sink().clone();
        let mut ctx = PullCtx::new(self.net.clone(), sink, self.db.clone(), self.limits.clone());
        if let Some(staged) = &self.staged {
            ctx = ctx.with_staged(staged.clone());
        }
        *self.ctx.locked() = Some(ctx);
        Ok(())
    }

    fn parallel(&self) -> usize {
        self.limits.parallel_layers
    }

    async fn fetch(&self, layer: &FeedLayer, into: &Arc<dyn Incoming>) -> ImageResult<LayerDone> {
        let wants = into.clone();
        let ctx = self
            .context()?
            .with_sink(into.sink().clone())
            .with_have(Arc::new(move |key: &str, size| wants.wants(key, size).map(|w| !w)) as Have);
        let report = self.reporter(layer);
        let held = self
            .spooled
            .locked()
            .get(&layer.descriptor.digest.to_string())
            .cloned();
        let done = if let Some(held) = held {
            self.fetch_spooled(&ctx, layer, held).await?
        } else if self.lazy {
            let found = self
                .lazy_found
                .locked()
                .remove(&layer.descriptor.digest.to_string());
            pull::pull_layer_lazy(&ctx, &layer.descriptor, &layer.diff_id, found).await?
        } else {
            pull::pull_layer(&ctx, &layer.descriptor, &layer.diff_id, report).await?
        };
        if let Some(complete) = &self.complete {
            complete(layer, &done);
        }
        Ok(done)
    }

    async fn finish(&self) -> ImageResult<()> {
        // (the pull has every file of the layers read whole: their spools
        // go before the layers are read back)
        self.spooled.locked().clear();
        Ok(())
    }

    fn end(&self) {
        // (the session of the pull goes with its last holder)
        *self.ctx.locked() = None;
        self.spooled.locked().clear();
    }
}

/// What the store the engine pulls into has, asked of it by plain calls
/// ([`LayerStore::holds_object`], [`LayerStore::open_file`]), for the staging
/// session of a pull.
pub struct StoreHeld {
    store: Arc<dyn LayerStore>,
    sync: velarx_base::sync::SyncMode,
    others: bool,
    /// Whether a pull counts on the files of the store; one that does not
    /// stages a copy of each.
    counted: bool,
}

impl StoreHeld {
    /// `others`: the store can have a file otherwise than as an object of
    /// its own (a read-only store, a file in the image of a layer).
    pub fn new(
        store: Arc<dyn LayerStore>,
        sync: velarx_base::sync::SyncMode,
        others: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            sync,
            others,
            counted: true,
        })
    }

    /// What `store` has, for a pull that names in it only files of its own:
    /// it copies what the store has, so no collection of another engine can
    /// take a file from under it (see [`ImageError::Vanished`]).
    pub fn copied(store: Arc<dyn LayerStore>, sync: velarx_base::sync::SyncMode) -> Arc<Self> {
        Arc::new(Self {
            store,
            sync,
            others: true,
            counted: false,
        })
    }
}

impl Held for StoreHeld {
    fn counts(&self) -> bool {
        self.counted
    }

    fn holds(&self, key: &str, size: u64) -> std::io::Result<bool> {
        if !self.counted {
            return Ok(false);
        }
        self.store
            .holds_object(key, size)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    fn open(&self, key: &str) -> Option<velarx_storage::ChunkFile> {
        self.store.open_file(key).ok()
    }

    fn others(&self) -> bool {
        self.others
    }

    fn sync(&self) -> velarx_base::sync::SyncMode {
        self.sync
    }
}

/// What the engine pulls into a store with.
pub struct Pull {
    /// The staging directory of the store's file system: the session of the
    /// pull is made there.
    pub staging_dir: PathBuf,
    /// The store the pull is for.
    pub store: Arc<dyn LayerStore>,
    /// What it has, for the plan of each layer.
    pub held: Arc<dyn Held>,
    pub fsverity: VerityMode,
    /// Where the engine keeps the tables of contents and the tar-splits of
    /// the layers.
    pub layers_root: PathBuf,
}

/// The layers of the list that are fetched: those the store does
/// not have, each blob once (a descriptor whose TOC cannot be used is the
/// layer of its blob, and two blobs may name one TOC; the same layer twice in
/// an image is one fetch).  The chain ids of the others are of no use to it.
pub fn to_fetch(layers: &[FeedLayer]) -> impl Iterator<Item = &FeedLayer> {
    let mut seen = HashSet::new();
    layers
        .iter()
        .filter(|l| !l.stored)
        .filter(move |l| seen.insert((l.key, l.descriptor.digest)))
}

/// The object `d` as the engine's check reads it: where it is `staged`,
/// else the file of the store.  `gone` is set when an object the pull did
/// not stage is not in the store (any more).
fn open_checked(
    staged: &HashMap<String, PathBuf>,
    held: &dyn Held,
    gone: &std::sync::atomic::AtomicBool,
    d: &str,
) -> std::io::Result<std::fs::File> {
    let stored = || held.open(d).filter(|c| c.offset == 0).map(|c| c.file);
    match staged.get(d).map(std::fs::File::open) {
        Some(Ok(file)) => Ok(file),
        // (the commit of a lazy layer that has the file too may take it
        // from the staging of a layer it waits in: the store's object
        // then, which the commit of the session takes)
        Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => stored().ok_or(e),
        Some(Err(e)) => Err(e),
        None => stored().ok_or_else(|| {
            gone.store(true, std::sync::atomic::Ordering::Relaxed);
            std::io::ErrorKind::NotFound.into()
        }),
    }
}

/// Pull `layers` through `feed` into the store of `parts`: the bytes go to a
/// staging session, every file is verified there, `check` (the engine's) sees
/// the layers and makes their identities and images before anything is named,
/// and what is pulled is made durable with two barriers (a `syncfs` before
/// the files are linked into `put/` and one after the store took them with
/// the images).  `layers` is the **whole ordered layer list of the image**,
/// those the store has included (`FeedLayer::stored`: nothing to fetch for
/// those, and nothing of them in `Pulled`).  A lazy layer's images wait in
/// the staging area until its completion.
pub async fn pull<R: Send + 'static>(
    parts: &Pull,
    feed: &Arc<dyn PullFeed>,
    layers: &[FeedLayer],
    check: Check<R>,
) -> ImageResult<Pulled<R>> {
    let result = pull_session(parts, feed, layers, check).await;
    feed.end();
    result
}

async fn pull_session<R: Send + 'static>(
    parts: &Pull,
    feed: &Arc<dyn PullFeed>,
    layers: &[FeedLayer],
    check: Check<R>,
) -> ImageResult<Pulled<R>> {
    let session = Session::create(&parts.staging_dir, parts.held.clone())?;
    let into = SessionIncoming::of(session.clone());
    feed.begin(&into).await?;

    // The layers to fetch, at most `parallel` at a time.
    let permits = Arc::new(Semaphore::new(feed.parallel().max(1)));
    let mut tasks: JoinSet<ImageResult<LayerDone>> = JoinSet::new();
    for layer in to_fetch(layers) {
        let (feed, into, layer, permits) =
            (feed.clone(), into.clone(), layer.clone(), permits.clone());
        tasks.spawn(async move {
            let _permit = permits
                .acquire_owned()
                .await
                .map_err(|_| ImageError::Layer("the pull was cancelled".into()))?;
            feed.fetch(&layer, &into).await
        });
    }
    let fetched = async {
        let mut pulled: Vec<LayerDone> = Vec::with_capacity(layers.len());
        let mut budget = ImageBudget::default();
        while let Some(joined) = tasks.join_next().await {
            let done = joined.map_err(|e| ImageError::Layer(format!("layer task: {e}")))??;
            budget.add(&done)?;
            let r = &done.report;
            info!(
                "Layer {}: fetched {} bytes in {} files, reused {} bytes in {} files",
                done.key, r.fetched_bytes, r.fetched_files, r.reused_bytes, r.reused_files
            );
            pulled.push(done);
        }
        Ok::<_, ImageError>(pulled)
    }
    .await;
    // (a refused layer ends the others: dropping the set aborts its tasks
    // but does not wait for them, and they hold the session, whose
    // directory is removed when the last of them is gone: the pull has
    // left nothing when it returns)
    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        // (the pull answers with its first refusal; a layer task that
        // panicked after it is still told)
        match joined {
            Err(e) if e.is_panic() => warn!("layer task of the pull: {e}"),
            _ => {}
        }
    }
    let pulled = fetched?;

    // Everything is verified: the feed's helpers are gone before the files
    // are named by what they hold.
    feed.finish().await?;
    let (store, held, fsverity) = (parts.store.clone(), parts.held.clone(), parts.fsverity);
    let (staging_dir, layers_root) = (parts.staging_dir.clone(), parts.layers_root.clone());
    tokio::task::spawn_blocking(move || {
        let verity = fsverity.manager();
        // (a file a fetcher staged that is not what its name says, or that
        // is gone: the transfer was complete and the file is not valid, the
        // pull fails)
        let failed = |e: std::io::Error| match e.kind() {
            std::io::ErrorKind::InvalidData => ImageError::Contradicted(e.to_string()),
            _ => ImageError::Storage(format!("cannot commit the pulled files: {e}")),
        };
        // Every staged file is verified first, once, and the engine's check
        // sees what each is to be named by and reads it where it is staged:
        // a pull it refuses names nothing in the store.  The commit that
        // follows only links, renames and syncs.
        let mut verified = session.verify(verity.as_ref()).map_err(failed)?;
        let (objects, staged) = verified.objects().map_err(failed)?;
        let objects: HashMap<String, velarx_storage::Object> =
            objects.into_iter().map(|c| (c.digest, c.object)).collect();
        let mut pulled = pulled;
        for l in &mut pulled {
            l.settle(&objects, &*held)?;
        }
        let gone = std::sync::atomic::AtomicBool::new(false);
        let at = |d: &str| open_checked(&staged, &*held, &gone, d);
        let Settlement {
            identities,
            held: inside,
            checked,
        } = check(&mut pulled, &at).map_err(|e| match gone.into_inner() {
            true => ImageError::Vanished(e.to_string()),
            false => e,
        })?;
        verified.leave(&inside);
        session.commit_verified(verified).map_err(failed)?;
        // (the table of contents and the tar-split of each layer, which the
        // barrier of the store makes durable with what it took: the rows
        // that name the layers come after it)
        for l in pulled.iter().filter(|l| !l.lazy) {
            l.write_files(&layers_root).map_err(failed)?;
        }
        // the images of the layers of a lazy pull wait in the staging area
        // (not synced: the layer is in progress), the others are the store's
        let mut ids = identities;
        // (two blobs may name one table of contents: one layer, made once)
        let mut seen = HashSet::new();
        let mut made = Vec::with_capacity(pulled.len());
        for l in pulled.iter().filter(|l| seen.insert(l.key)) {
            let image = ids.images.remove(&l.key).ok_or_else(|| {
                ImageError::Storage(format!("the engine made no image for layer {}", l.key))
            })?;
            let artifact = ids.artifacts.get(&l.key).cloned().ok_or_else(|| {
                ImageError::Storage(format!("no identity was made for layer {}", l.key))
            })?;
            made.push((
                l.lazy,
                NewLayer {
                    key: l.key,
                    image,
                    artifact,
                },
            ));
        }
        let (apart, own): (Vec<_>, Vec<_>) = made.into_iter().partition(|(lazy, _)| *lazy);
        let (apart, own): (Vec<NewLayer>, Vec<NewLayer>) = (
            apart.into_iter().map(|(_, l)| l).collect(),
            own.into_iter().map(|(_, l)| l).collect(),
        );
        if !apart.is_empty() {
            let area = velarx_content::pull::staged::Staging::new(&staging_dir);
            area.create()?;
            let stand_in = FileStore::new(area.objects_stand_in())
                .map_err(|e| ImageError::Storage(e.to_string()))?
                .with_sync(velarx_base::sync::SyncMode::None);
            write_layer_images_in(&apart, stand_in.root(), Durable::new(&stand_in))?;
        }
        let mut synced = Synced::default();
        if !own.is_empty() {
            let put = std::fs::File::open(session.put_dir())
                .map_err(|e| ImageError::Storage(e.to_string()))?;
            store.put(put.as_fd(), &own).map_err(|e| match e.kind {
                DriverErrorKind::NotFound => ImageError::Vanished(e.message().to_string()),
                _ => e.into(),
            })?;
            synced = store.sync()?;
        }
        let artifacts = apart
            .into_iter()
            .chain(own)
            .map(|l| (l.key, l.artifact))
            .collect();
        Ok(Pulled {
            layers: pulled,
            artifacts,
            checked,
            synced,
        })
    })
    .await
    .map_err(|e| ImageError::Storage(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// The engine's check of a pull reads an object whose staged name a
    /// lazy commit took from the store, where the commit put it first; one
    /// the store does not have fails, and is not an object gone from the
    /// store, which only one that was not staged is.
    #[test]
    fn a_staged_file_that_is_gone_is_read_from_the_store() {
        let tmp = tempfile::tempdir().unwrap();
        let store = velarx_storage::FileStore::new(tmp.path().join("files")).unwrap();
        let alg = velarx_types::digest::Algorithm::Sha256;
        let body = b"taken by a lazy commit";
        let taken = velarx_storage::fsverity_digest_of(alg, body);
        let lost = velarx_storage::fsverity_digest_of(alg, b"lost");
        let object = velarx_storage::Object::new(&taken, false).unwrap();
        let at = store.object_path(&object);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, body).unwrap();
        let staged: HashMap<String, PathBuf> = [&taken, &lost]
            .map(|d| (d.clone(), tmp.path().join("gone").join(d)))
            .into();
        let gone = std::sync::atomic::AtomicBool::new(false);
        let mut read = Vec::new();
        open_checked(&staged, &store, &gone, &taken)
            .unwrap()
            .read_to_end(&mut read)
            .unwrap();
        assert_eq!(read, body);
        let e = open_checked(&staged, &store, &gone, &lost).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert!(!gone.load(std::sync::atomic::Ordering::Relaxed));
        assert!(open_checked(&HashMap::new(), &store, &gone, &lost).is_err());
        assert!(gone.load(std::sync::atomic::Ordering::Relaxed));
    }
}
