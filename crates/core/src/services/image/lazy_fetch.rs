// SPDX-License-Identifier: Apache-2.0
//! The funnel of the files of lazily pulled layers in this engine process:
//! the misses of the FUSE servers (`crate::image_fetch`), the copies of a
//! lazy image and the completion of its pull all go through it.
//!
//! * A file is fetched once by the process: a second request for a file of
//!   a layer that is in flight joins its fetch (the table of the fetches in
//!   flight, by layer and file, is this process's only).
//! * Across processes the layer is the unit: the files are staged in the
//!   ONE staging directory of the layer (`staging/layers/<stem>`), under its
//!   lease (`staging/meta/<stem>/lease`), which this process takes once for
//!   all its fetches of the layer.  Another engine that fetches the layer
//!   holds it meanwhile: the kernel gives the lease when that one lets go
//!   (no polling), and what it staged is not asked for again.
//! * The fetches a start makes (`Wait`, `OnDemand`) go first: the completion
//!   of the pull of the layers does not send a fetch while one is in
//!   flight, nor for a moment after the last (the state machine of the
//!   completions is told when they begin and end).
//! * The fetch itself is the engine's ordered list of fetchers, walked by
//!   `StagedFetch` (`Fetch(layer, [digest], urgency)`): the engine routes the
//!   request; it fetches nothing itself.  The list of a repository is opened
//!   once and kept; one whose call failed is opened again by the next fetch.

use super::*;
use futures::future::{BoxFuture, FutureExt, RemoteHandle, Shared};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex as StdMutex, Weak};
use velarx_base::sync::Locked;
use velarx_content::fetcher::fetch::{Parts, Urgency};
use velarx_content::pull::staged_fetch::{Committed, StagedFetch};
use velarx_content::pull::start_set;
use velarx_registry::auth::RegistryAccess;

type Outcome = Result<Walked, Arc<ImageError>>;
use velarx_content::pull::staged_fetch::Walked;
/// What a list of fetchers was opened for: the repository, its TLS
/// verification, whether its pull had credentials, and certificates.
type WalkKey = (String, bool, bool, bool);

/// The walker of the layers of `repository` reached as `reach` says.
fn walk_key(repository: String, reach: &velarx_db::LayerReach) -> WalkKey {
    (repository, reach.tls_verify, reach.creds, reach.certs)
}

/// A list of fetchers a pull opened, and the number of the credentials it
/// was opened with.
type OpenedWalker = Option<(u64, Arc<StagedFetch>)>;
/// The lease of a layer this process holds while it fetches into it.
type LeaseSlot = Arc<tokio::sync::Mutex<Weak<velarx_content::pull::staged::LayerHeld>>>;
/// A file in a fetch in flight, which the requests of the file join.
struct InFlight {
    /// The number of the fetch (which entries of the table are still its
    /// own)
    id: u64,
    urgency: Urgency,
    /// True once the file is staged or the fetch ended
    staged: tokio::sync::watch::Receiver<bool>,
    fetch: Shared<BoxFuture<'static, Outcome>>,
}

/// A layer of a pull the start set is fetched from: its key, its descriptor
/// as it was staged, its table, and the table as the layer has it.
pub(super) type StartLayer = (LayerKey, OciDescriptor, Arc<Toc>, bytes::Bytes);

/// The files of the start set of an image (`start_set`), in each of its
/// layers (the lowest first): the engine's files, the program and the files
/// of the profile.
pub(super) fn plan_start_set(
    layers: &[StartLayer],
    config: &velarx_types::OciImageConfig,
    profile: &[String],
) -> Vec<Vec<String>> {
    let tocs: Vec<&Toc> = layers.iter().map(|(_, _, toc, _)| &**toc).collect();
    let mut sets = vec![Vec::new(); layers.len()];
    for (at, digest) in start_set::Layers::new(&tocs).start_set(config, profile) {
        sets[at].push(digest);
    }
    sets
}

/// What a pull tells the funnel of the layers it staged.
#[derive(Clone)]
pub(super) struct PulledFrom {
    pub repository: String,
    pub reach: velarx_db::LayerReach,
    /// The bytes of the manifest
    pub manifest: Vec<u8>,
}

impl PulledFrom {
    fn walk(&self) -> WalkKey {
        walk_key(self.repository.clone(), &self.reach)
    }
}

/// A fetch of a start in flight (`Wait` or `OnDemand`): the completion of
/// its layer yields while it is.
struct StartGuard {
    starts: Option<super::completer::Starts>,
    layer: velarx_lazy_core::LayerId,
}

impl StartGuard {
    fn new(service: &ImageService, key: &LayerKey) -> Self {
        let layer = service.funnel.layer_id(key);
        let starts = service.starts();
        if let Some(starts) = &starts {
            starts.tell(velarx_lazy_core::Event::StartBegan(layer));
        }
        Self { starts, layer }
    }
}

impl Drop for StartGuard {
    fn drop(&mut self) {
        if let Some(starts) = &self.starts {
            starts.tell(velarx_lazy_core::Event::StartEnded(self.layer));
        }
    }
}

/// A start set being fetched into a layer: the window of the layer waits
/// until it is there.
struct SetGuard {
    funnel: Arc<LazyFunnel>,
    key: LayerKey,
}

impl SetGuard {
    fn new(funnel: &Arc<LazyFunnel>, key: &LayerKey) -> Self {
        *funnel.setting.locked().entry(*key).or_default() += 1;
        Self {
            funnel: funnel.clone(),
            key: *key,
        }
    }
}

impl Drop for SetGuard {
    fn drop(&mut self) {
        let mut setting = self.funnel.setting.locked();
        if let Some(n) = setting.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                setting.remove(&self.key);
            }
        }
    }
}

/// What a fetch of a file of a staged layer needs: its descriptor, its
/// table, and the repository and the list of fetchers it comes through.
struct LayerCtx {
    desc: OciDescriptor,
    toc: Arc<Toc>,
    /// The table as the layer has it (compressed), which the fetchers are
    /// told
    toc_z: bytes::Bytes,
    /// The position of each regular file in `toc`, by its fs-verity digest
    /// (made when a miss asks for it)
    files: std::sync::OnceLock<HashMap<String, usize>>,
    /// The startup profile of the image, when its pull got one (the files
    /// of the image in the order a start read them)
    profile: std::sync::OnceLock<Arc<[String]>>,
    /// The repository, its TLS verification, whether its pull had credentials
    walk: WalkKey,
    manifest: Vec<u8>,
    /// Whether a miss may fetch the files that follow it (the window): not
    /// when every pull that names the layer is on-demand, which fetches the
    /// file a container read and nothing else
    window: bool,
}

/// Whether a miss in the staged layer `name` fetches the files that follow
/// it: by the states of the pulls that name the layer (the pulls that do not
/// name it do not count).
fn layer_has_window(area: &velarx_content::pull::staged::Staging, name: &str) -> bool {
    let states: Vec<_> = area
        .pull_records()
        .filter(|p| p.layers.iter().any(|l| l == name))
        .map(|p| area.state(&p.id).ok().map(|s| s.state.core()))
        .collect();
    velarx_lazy_policy_core::layer_window(&states)
}

impl LazyFunnel {
    /// The number of the layer `key` in the state machine of the
    /// completions.
    pub(super) fn layer_id(&self, key: &LayerKey) -> velarx_lazy_core::LayerId {
        let mut ids = self.layer_ids.locked();
        let next = ids.len() as velarx_lazy_core::LayerId;
        *ids.entry(*key).or_insert(next)
    }
}

impl LayerCtx {
    fn files(&self) -> &HashMap<String, usize> {
        self.files
            .get_or_init(|| velarx_content::pull::window::file_positions(&self.toc))
    }
}

/// The fetches of lazy files of this process.
#[derive(Default)]
pub(crate) struct LazyFunnel {
    /// The lists of fetchers, by what they were opened for, with the
    /// number of the credentials they were opened with
    walkers: tokio::sync::Mutex<HashMap<WalkKey, (u64, Arc<StagedFetch>)>>,
    /// The number of the credentials in [`LazyFunnel::access`]: a list
    /// opened with other ones is opened again
    access_epoch: std::sync::atomic::AtomicU64,
    /// The leases of the layers this process fetches into, shared by its
    /// fetches of the layer while one runs
    leases: StdMutex<HashMap<LayerKey, LeaseSlot>>,
    /// The fetches in flight, by layer and file
    inflight: StdMutex<HashMap<(LayerKey, String), InFlight>>,
    /// The number of the next fetch in flight
    fetches: std::sync::atomic::AtomicU64,
    /// The windows fetched after the misses of each layer
    windows: StdMutex<HashMap<LayerKey, u32>>,
    /// The start sets being fetched, by layer: how many
    setting: StdMutex<HashMap<LayerKey, usize>>,
    /// The number of each layer the engine has seen
    layer_ids: StdMutex<HashMap<LayerKey, velarx_lazy_core::LayerId>>,
    /// What a fetch of each staged layer needs, read once
    layers: StdMutex<HashMap<LayerKey, Arc<LayerCtx>>>,
    /// The credentials and certificates of the commands, by the repository
    /// (`registry/repository`) they are for: in memory, and in the store
    /// of the service manager for the next engine when there is one
    access: StdMutex<HashMap<String, KeptAccess>>,
    /// Where `access` is kept across a restart of the engine (none: it is
    /// not)
    store: std::sync::OnceLock<super::kept_access::AccessStore>,
}

impl LazyFunnel {
    /// Keep `kept` (`access`, locked: the changes are kept in their order)
    /// for the next engine.
    fn keep(&self, kept: &HashMap<String, KeptAccess>) {
        let Some(store) = self.store.get() else {
            return;
        };
        let access = kept.iter().map(|(r, k)| (r.as_str(), &k.access)).collect();
        if let Err(e) = store.keep(&access) {
            warn!(
                "The credentials of the lazy pulls of {} repositories are not kept for the \
                 next engine: {e}",
                access.len()
            );
        }
    }
}

/// The repositories the pull `pull` is known under.
pub(super) fn repositories_of(
    pull: &velarx_content::pull::staged::StagedPull,
) -> ImageResult<BTreeSet<String>> {
    let mut repositories: BTreeSet<String> = pull
        .tags
        .iter()
        .map(|t| t.repository.clone())
        .chain(pull.digest_names.iter().map(|(n, _)| n.clone()))
        .collect();
    if let Some(pulled_from) = &pull.registry_ref {
        repositories.insert(ImageReference::parse(pulled_from)?.name());
    }
    Ok(repositories)
}

/// The repository the `--creds` and `--cert-dir` of a command that names
/// the pull `pull` `reference` are for (none: there are none, and the
/// entries of an auth file say what they are for).  By the id of a pull known
/// under several repositories they cannot say which one: an error.
pub(super) fn access_repository(
    pull: &velarx_content::pull::staged::StagedPull,
    reference: &str,
    access: &RegistryAccess,
) -> ImageResult<Option<String>> {
    let repositories = repositories_of(pull)?;
    // (as the staging finds a pull: an id, or a prefix of one, before a name)
    let bare = reference
        .strip_prefix("sha256:")
        .or_else(|| reference.strip_prefix("sha512:"))
        .unwrap_or(reference);
    let by_id = !bare.is_empty()
        && bare.chars().all(|c| c.is_ascii_hexdigit())
        && pull.id.starts_with(bare);
    let named = ImageReference::parse(reference)
        .ok()
        .map(|r| r.name())
        .filter(|name| !by_id && repositories.contains(name));
    match named {
        Some(name) => Ok(Some(name)),
        None if repositories.len() == 1 => Ok(repositories.first().cloned()),
        None if access.creds.is_none() && access.certs.is_none() => Ok(None),
        None => {
            let all = Vec::from_iter(repositories).join(", ");
            Err(ImageError::Invalid(format!(
                "the image was pulled as {all}: name it in the repository that --creds \
                 and --cert-dir are for"
            )))
        }
    }
}

/// What the fetches from one repository may use of what commands gave.
struct KeptAccess {
    access: RegistryAccess,
}

/// `work` on the blocking pool.
async fn blocking<R: Send + 'static>(
    work: impl FnOnce() -> ImageResult<R> + Send + 'static,
) -> ImageResult<R> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| ImageError::Storage(e.to_string()))?
}

/// An error of a fetch that was joined: the kind the completion acts on
/// is kept.
fn unshared(e: Arc<ImageError>) -> ImageError {
    match Arc::try_unwrap(e) {
        Ok(e) => e,
        Err(e) => match &*e {
            ImageError::Unauthorized(m) => ImageError::Unauthorized(m.clone()),
            ImageError::Forbidden(m) => ImageError::Forbidden(m.clone()),
            ImageError::RegistryNotFound(m) => ImageError::RegistryNotFound(m.clone()),
            ImageError::Contradicted(m) => ImageError::Contradicted(m.clone()),
            ImageError::Transfer {
                party,
                object,
                failure,
            } => ImageError::Transfer {
                party: party.clone(),
                object: object.clone(),
                failure: failure.clone(),
            },
            ImageError::Layer(m) => ImageError::Layer(m.clone()),
            ImageError::Io(io) => ImageError::Io(std::io::Error::new(io.kind(), io.to_string())),
            other => ImageError::transfer(
                "store",
                velarx_proto::transfer::FailureClass::Transient,
                other.to_string(),
            ),
        },
    }
}

impl ImageService {
    /// Keep the credentials and certificates of a command about the pull
    /// `id`, which it names `reference`, for the fetches of the layers that
    /// were pulled with such (they are not stored).  They are for the
    /// repository the command names, and for no other: a layer recorded
    /// under another one gets none of `--creds` and `--cert-dir`.  The
    /// entries of an auth file, whose keys name what they are for, also
    /// serve the repositories of such layers that no command named.  A
    /// command that names by its id a pull of several repositories cannot
    /// say which one `--creds` and `--cert-dir` are for: an error.
    pub(crate) fn set_lazy_access(
        &self,
        id: &str,
        reference: &str,
        access: &RegistryAccess,
    ) -> ImageResult<()> {
        if access.is_empty() {
            return Ok(());
        }
        let area = self.staging_area();
        let Some(pull) = area.pull(id)? else {
            return Ok(());
        };
        let given_for = access_repository(&pull, reference, access)?;
        let mut others = BTreeSet::new();
        if !access.auths.is_empty() {
            for key in pull.layers.iter().filter_map(|k| LayerKey::parse(k)) {
                if let Some(from) = area.layer(&key)?.and_then(|l| l.meta.registry_ref.clone()) {
                    others.insert(ImageReference::parse(&from)?.name());
                }
            }
        }
        let mut kept = self.funnel.access.locked();
        for repository in others {
            match kept.get_mut(&repository) {
                Some(k) => k.access.auths.extend(access.auths.clone()),
                None => {
                    let access = RegistryAccess {
                        auths: access.auths.clone(),
                        ..Default::default()
                    };
                    kept.insert(repository, KeptAccess { access });
                }
            }
        }
        if let Some(repository) = given_for {
            let mut own = access.clone();
            if let Some(before) = kept.get(&repository) {
                own.auths = before.access.auths.clone();
                own.auths.extend(access.auths.clone());
            }
            kept.insert(repository, KeptAccess { access: own });
        }
        self.funnel.keep(&kept);
        drop(kept);
        // (the lists opened without them are opened again)
        self.funnel
            .access_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// Keep the access of the lazy fetches in `store` from now on, starting
    /// with what it holds (what the engine before this one kept): the
    /// number of the repositories it has access for.  Call it once, before
    /// the engine serves.  What the store holds may be lost (an error), it
    /// keeps what comes all the same.
    pub fn keep_lazy_access_in(
        &self,
        store: super::kept_access::AccessStore,
    ) -> ImageResult<usize> {
        let restored = store.restored();
        let mut kept = self.funnel.access.locked();
        if self.funnel.store.set(store).is_err() {
            return Err(ImageError::Invalid(
                "the access of the lazy pulls is kept already".into(),
            ));
        }
        for (repository, access) in restored? {
            kept.insert(repository, KeptAccess { access });
        }
        drop(kept);
        // (what no pull needs any more goes)
        self.prune_lazy_access()?;
        self.funnel
            .access_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.funnel.access.locked().len())
    }

    /// The file of the access of the lazy fetches, for the engine this one
    /// executes (a reload).
    pub fn lazy_access_passed_on(
        &self,
    ) -> std::io::Result<Option<super::kept_access::StoredAccess>> {
        match self.funnel.store.get() {
            Some(store) => store.passed_on(),
            None => Ok(None),
        }
    }

    /// The access kept for repositories no staged pull or layer comes from
    /// any more goes (from the store of the service manager too).
    fn prune_lazy_access(&self) -> ImageResult<()> {
        let area = self.staging_area();
        // (locked while the pulls are read: a pull whose access comes in
        // meanwhile was read)
        let mut kept = self.funnel.access.locked();
        if kept.is_empty() {
            return Ok(());
        }
        let mut wanted = BTreeSet::new();
        for pull in area.pull_records() {
            wanted.extend(repositories_of(&pull)?);
            for key in pull.layers.iter().filter_map(|k| LayerKey::parse(k)) {
                if let Some(from) = area.layer(&key)?.and_then(|l| l.meta.registry_ref.clone()) {
                    wanted.insert(ImageReference::parse(&from)?.name());
                }
            }
        }
        let before = kept.len();
        kept.retain(|repository, _| wanted.contains(repository));
        if kept.len() != before {
            self.funnel.keep(&kept);
        }
        Ok(())
    }

    /// Stage the files `files` (fs-verity digests) of the lazily staged
    /// layer `key` in its staging directory: those in flight are joined,
    /// the others fetched in one request.  Returns what this call fetched
    /// (the compressed bytes, and what the fetchers but the registry fetcher
    /// staged).
    pub async fn stage_lazy(
        &self,
        key: &LayerKey,
        files: Vec<String>,
        urgency: Urgency,
    ) -> ImageResult<Walked> {
        self.stage_begin(key, files, urgency).await
    }

    /// [`ImageService::stage_lazy`], its fetches in the table of those in
    /// flight when this returns (a fetch asked for later joins them): the
    /// future waits for them.  A request that joins a fetch waits for its
    /// own files as each is staged, not for the whole fetch.  A file in
    /// flight in the completion's batch (`background`) is asked for again on
    /// its own by a more urgent request, and the next requests of it join
    /// that one (a name that exists is success, so the two fetches agree).
    fn stage_begin(
        &self,
        key: &LayerKey,
        files: Vec<String>,
        urgency: Urgency,
    ) -> BoxFuture<'static, ImageResult<Walked>> {
        let (joined, own) = {
            let mut inflight = self.funnel.inflight.locked();
            let mut joined = Vec::new();
            let mut new: Vec<String> = Vec::new();
            for f in files {
                match inflight.get(&(*key, f.clone())) {
                    Some(fl) if fl.urgency >= urgency.min(Urgency::Ahead) => {
                        joined.push((f, fl.staged.clone(), fl.fetch.clone()))
                    }
                    _ if !new.contains(&f) => new.push(f),
                    _ => {}
                }
            }
            let own = (!new.is_empty()).then(|| {
                let id = self
                    .funnel
                    .fetches
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let senders: Arc<HashMap<String, tokio::sync::watch::Sender<bool>>> = Arc::new(
                    new.iter()
                        .map(|f| (f.clone(), tokio::sync::watch::channel(false).0))
                        .collect(),
                );
                let (this, layer, batch) = (self.clone(), *key, new.clone());
                let funnel = Arc::downgrade(&self.funnel);
                let told = senders.clone();
                let task = tokio::spawn(async move {
                    let staged = |k: &str| {
                        if let Some(tx) = told.get(k) {
                            tx.send_replace(true);
                        }
                    };
                    let outcome = this
                        .stage_batch(&layer, batch, (urgency, &staged))
                        .await
                        .map_err(Arc::new);
                    if let Some(funnel) = funnel.upgrade() {
                        let mut inflight = funnel.inflight.locked();
                        for k in told.keys() {
                            // (an entry a more urgent fetch took is that one's)
                            let k = (layer, k.clone());
                            if inflight.get(&k).is_some_and(|fl| fl.id == id) {
                                inflight.remove(&k);
                            }
                        }
                    }
                    for tx in told.values() {
                        tx.send_replace(true);
                    }
                    outcome
                });
                let shared = async move {
                    task.await.unwrap_or_else(|e| {
                        Err(Arc::new(ImageError::Layer(format!("the fetch ended: {e}"))))
                    })
                }
                .boxed()
                .shared();
                for (f, tx) in senders.iter() {
                    let entry = InFlight {
                        id,
                        urgency,
                        staged: tx.subscribe(),
                        fetch: shared.clone(),
                    };
                    inflight.insert((*key, f.clone()), entry);
                }
                shared
            });
            (joined, own)
        };
        let (this, key) = (self.clone(), *key);
        let start = (urgency >= Urgency::Wait).then(|| StartGuard::new(self, &key));
        async move {
            let _start = start;
            let mut walked = Walked::default();
            if let Some(own) = own {
                walked = own.await.map_err(unshared)?;
            }
            for (file, mut staged, fetch) in joined {
                // (the sender goes when the fetch ended)
                let _ = staged.wait_for(|s| *s).await;
                if this.lazy_file(&key, &file)?.is_none() {
                    fetch.await.map_err(unshared)?;
                    return Err(ImageError::Storage(format!(
                        "{file} of layer {key} was not staged"
                    )));
                }
            }
            Ok(walked)
        }
        .boxed()
    }

    /// Fetch the files a start of the image reads (`start_set`) from the
    /// layers `layers` (the lazy ones, the lowest first, each with its
    /// table), in the background: they are staged while the container is
    /// made, and what asks for one meanwhile joins the fetch.  `profile` is
    /// the startup profile of the image, when the pull asked for one: its
    /// files come after the others, in its order, and the window of the
    /// layers follows it.  A hint: what cannot be fetched is fetched when it
    /// is read.
    pub(super) async fn fetch_start_set(
        &self,
        (layers, pulled): (Vec<StartLayer>, PulledFrom),
        opened: impl std::future::Future<Output = OpenedWalker>,
        (first, config): (Vec<Vec<String>>, velarx_types::OciImageConfig),
        profile: Option<impl std::future::Future<Output = Vec<String>> + Send + 'static>,
        policy: velarx_proto::lazy::LazyPolicy,
    ) {
        // (what a fetch of the layers needs is what the pull has in hand:
        // it is not read from the staging and parsed again)
        let walk = pulled.walk();
        if let Some(opened) = opened.await {
            let mut walkers = self.funnel.walkers.lock().await;
            if self.kept_walker(&walkers, &walk).is_none() {
                walkers.insert(walk.clone(), opened);
            }
        }
        let ctxs: Vec<Arc<LayerCtx>> = {
            let mut kept = self.funnel.layers.locked();
            layers
                .iter()
                .map(|(key, desc, toc, toc_z)| {
                    // (a layer that a progressive pull names keeps its window)
                    let window = velarx_lazy_policy_core::window_after(
                        policy.core(),
                        kept.get(key).is_some_and(|c| c.window),
                    );
                    let ctx = Arc::new(LayerCtx {
                        desc: desc.clone(),
                        files: std::sync::OnceLock::new(),
                        profile: std::sync::OnceLock::new(),
                        toc: toc.clone(),
                        toc_z: toc_z.clone(),
                        walk: walk.clone(),
                        manifest: pulled.manifest.clone(),
                        window,
                    });
                    kept.insert(*key, ctx.clone());
                    ctx
                })
                .collect()
        };
        // (an on-demand pull fetches what a container reads: no start set,
        // no startup profile)
        let (set, profile) = (
            policy.may_fetch(Reason::StartSet),
            profile.filter(|_| policy.may_fetch(Reason::StartupProfile)),
        );
        if !set && profile.is_none() {
            return;
        }
        // (the fetches are in the table of those in flight when this
        // returns: a read of one of the files joins it)
        let first = self.begin_set(&layers, if set { first } else { Vec::new() });
        let this = self.clone();
        tokio::spawn(async move {
            let mut done = first.await;
            if let Some(asked) = profile {
                let profile: Arc<[String]> = asked.await.into();
                if !profile.is_empty() {
                    for ctx in &ctxs {
                        let _ = ctx.profile.set(profile.clone());
                    }
                    let (tocs, files) = (layers.clone(), profile.clone());
                    let sets =
                        tokio::task::spawn_blocking(move || plan_start_set(&tocs, &config, &files))
                            .await
                            .unwrap_or_default();
                    done.extend(this.begin_set(&layers, sets).await);
                }
            }
            for failed in done.into_iter().filter_map(Result::err) {
                debug!("The start set of the image: {failed}");
            }
        });
    }

    /// Fetch the program `command` (looked up in the `PATH` `path`) of a
    /// container made on the pull `pull`, and what its loader reads, while
    /// the container is made: the program and the cache of the loader, then
    /// the interpreter and the libraries the program needs, then theirs,
    /// each round in one request for each layer, the requests of a start.
    /// A hint, in the background: what is not fetched here is fetched when
    /// it is read.
    pub(crate) fn fetch_program(
        &self,
        pull: &velarx_content::pull::staged::StagedPull,
        command: String,
        path: Option<String>,
    ) {
        /// The rounds of libraries: a program, its libraries, theirs.
        const ROUNDS: usize = 4;
        let (this, keys) = (self.clone(), pull.layers.clone());
        tokio::spawn(async move {
            // (the lazy layers of the pull, the lowest first)
            let mut layers: Vec<(LayerKey, Arc<LayerCtx>)> = Vec::new();
            for key in keys.iter().filter_map(|k| LayerKey::parse(k)) {
                if let Ok(ctx) = this.lazy_layer_ctx(&key).await {
                    layers.push((key, ctx));
                }
            }
            let tocs: Vec<Arc<Toc>> = layers.iter().map(|(_, c)| c.toc.clone()).collect();
            let keys: Vec<LayerKey> = layers.iter().map(|(k, _)| *k).collect();
            let at = |files: Vec<(usize, &velarx_storage::TocEntry)>| -> Vec<(usize, String)> {
                files
                    .into_iter()
                    .filter_map(|(l, e)| Some((l, e.verity()?)))
                    .collect()
            };
            let (mut round, cache) = {
                let all: Vec<&Toc> = tocs.iter().map(|t| &**t).collect();
                let names = start_set::Layers::new(&all);
                let program = names.program(&command, path.as_deref());
                let cache = names.file(start_set::LOADER_CACHE);
                (
                    at(program.into_iter().collect()),
                    at(cache.into_iter().collect()),
                )
            };
            let mut seen = std::collections::HashSet::new();
            for n in 0..ROUNDS {
                round.retain(|f| seen.insert(f.clone()));
                let mut fetch = round.clone();
                if n == 0 {
                    fetch.extend(cache.iter().cloned());
                }
                if fetch.is_empty() {
                    break;
                }
                let mut sets = vec![Vec::new(); keys.len()];
                for (l, d) in &fetch {
                    sets[*l].push(d.clone());
                }
                let fetches = keys
                    .iter()
                    .zip(sets)
                    .filter(|(_, files)| !files.is_empty())
                    .map(|(key, files)| this.stage_begin(key, files, Urgency::Wait));
                futures::future::join_all(fetches).await;
                let file_of = |(l, d): &(usize, String)| match this.lazy_file(&keys[*l], d) {
                    Ok(file) => file,
                    Err(e) => {
                        debug!("{d} is not read for the start: {e}");
                        None
                    }
                };
                let programs: Vec<std::fs::File> = round.iter().filter_map(file_of).collect();
                let cache_file = cache.first().and_then(file_of);
                let tocs = tocs.clone();
                round = tokio::task::spawn_blocking(move || {
                    let all: Vec<&Toc> = tocs.iter().map(|t| &**t).collect();
                    let names = start_set::Layers::new(&all);
                    let cache = cache_file
                        .map(|f| start_set::loader_cache(&f))
                        .unwrap_or_default();
                    let mut libraries = Vec::new();
                    for file in programs {
                        let loader = start_set::loader_of(&file);
                        libraries.extend(
                            names
                                .libraries(&loader, &cache)
                                .into_iter()
                                .filter_map(|(l, e)| Some((l, e.verity()?))),
                        );
                    }
                    libraries
                })
                .await
                .unwrap_or_default();
            }
        });
    }

    /// The fetches of the files `sets` of `layers`, each layer's in one
    /// request, begun now: the window of a layer waits until its fetch
    /// ends.
    fn begin_set(
        &self,
        layers: &[StartLayer],
        sets: Vec<Vec<String>>,
    ) -> impl std::future::Future<Output = Vec<ImageResult<Walked>>> {
        let fetches: Vec<_> = layers
            .iter()
            .zip(sets)
            .filter(|(_, files)| !files.is_empty())
            .map(|((key, ..), files)| {
                let guard = SetGuard::new(&self.funnel, key);
                self.stage_begin(key, files, Urgency::Wait)
                    .inspect(move |_| drop(guard))
            })
            .collect();
        futures::future::join_all(fetches)
    }

    /// Open the list of fetchers the layers of a pull will be fetched
    /// through while the pull goes on: [`ImageService::fetch_start_set`]
    /// keeps it, and it goes with the pull when the pull ends otherwise.
    /// The fetchers are told of each layer of `accepted` (its descriptor
    /// and its table as the layer has it) as soon as the pull accepted it,
    /// each layer at once: the first fetch of a layer does not wait for it.
    pub(super) fn open_walker(
        &self,
        pulled: &PulledFrom,
        accepted: futures::channel::mpsc::UnboundedReceiver<(OciDescriptor, bytes::Bytes)>,
    ) -> RemoteHandle<OpenedWalker> {
        use futures::StreamExt;
        let (this, pulled) = (self.clone(), pulled.clone());
        let (open, opened) = async move {
            let walk = pulled.walk();
            let opened = this
                .open_lazy_walker((&walk, &pulled.manifest))
                .await
                .map_err(|e| debug!("The fetchers of the pull are not opened: {e}"))
                .ok();
            if let Some((_, walker)) = &opened {
                accepted
                    .for_each_concurrent(None, |(desc, toc_z)| async move {
                        let stem = LayerKey::expected(&desc).file_stem();
                        if let Err(e) = walker.tell_layer(&stem, &desc, &toc_z).await {
                            debug!("The fetchers are not told of {}: {e}", desc.digest);
                        }
                    })
                    .await;
            }
            opened
        }
        .remote_handle();
        tokio::spawn(open);
        opened
    }

    /// One request for the files `files` of `key`, under the lease of the
    /// layer: what the store or the staging of the layer has by then (another
    /// engine staged it while this one waited for the lease) is not asked for.
    async fn stage_batch(
        &self,
        key: &LayerKey,
        files: Vec<String>,
        (urgency, told): (Urgency, &(dyn Fn(&str) + Send + Sync)),
    ) -> ImageResult<Walked> {
        let lease = self.layer_lease(key).await?;
        let staged = async {
            let left = self.lacking(key, files).await?;
            if left.is_empty() {
                return Ok(Walked::default());
            }
            // (the layer is read after the filter: its staging goes when its
            // last file is in the store)
            let ctx = self.lazy_layer_ctx(key).await?;
            let mut stale = false;
            let staged = match self.lazy_walker((&ctx.walk, &ctx.manifest)).await {
                Ok(walker) => {
                    let staged = walker
                        .stage_files(
                            &key.file_stem(),
                            &ctx.desc,
                            (&ctx.toc, &ctx.toc_z),
                            left,
                            (urgency, told, &self.committed()),
                        )
                        .await;
                    stale = walker.stale();
                    staged
                }
                Err(e) => Err(e),
            };
            if stale {
                self.funnel.walkers.lock().await.remove(&ctx.walk);
            }
            if staged.is_err() {
                self.reach_again(key, &ctx.walk).await;
            }
            staged
        }
        .await;
        drop(lease);
        self.prune_lease(key);
        staged
    }

    /// Whether the store holds a file, for a walk that stages into a lazy
    /// layer: the commit of another layer that has the file (the completion
    /// of another image that shares it) may take it from this staging while
    /// the walk checks it, which is no lie of the fetcher that staged it.
    fn committed(&self) -> Committed {
        let storage = self.storage.clone();
        Arc::new(move |key: &str| {
            storage
                .holds(&[key.to_string()])
                .is_ok_and(|held| held.first() == Some(&true))
        })
    }

    /// The files of `files` (fs-verity digests) that neither the store nor
    /// the staging of the layer `key` has.
    async fn lacking(&self, key: &LayerKey, files: Vec<String>) -> ImageResult<Vec<String>> {
        let (storage, staged) = (self.storage.clone(), self.staging_area().layer_files(key));
        blocking(move || {
            let staged = velarx_storage::FileStore::new(&staged).ok();
            let held = storage.holds(&files)?;
            Ok(files
                .into_iter()
                .zip(held)
                .filter(|(d, held)| {
                    !held && !staged.as_ref().is_some_and(|s| s.get_path(d).is_some())
                })
                .map(|(d, _)| d)
                .collect())
        })
        .await
    }

    /// Stage the files of the layer `key` (`layer`, its verified table
    /// `toc`, `toc_z` as the layer has it) that an image made with
    /// `threshold` holds itself, which the store lacks, under the lease of
    /// the layer: the files of a lazy pull that stay in its staging until
    /// the layer is committed.  `walker` is the pull's list of fetchers.
    /// The lease is given back held: the image is made from the staged files
    /// before an eager pull of the layer can take its staging away.
    pub(super) async fn stage_held(
        &self,
        walker: &StagedFetch,
        (key, layer): (&LayerKey, &OciDescriptor),
        (toc, toc_z): (&Toc, &[u8]),
        threshold: i64,
    ) -> ImageResult<Arc<velarx_content::pull::staged::LayerHeld>> {
        let held = toc
            .entries
            .iter()
            .filter(|e| e.has_content() && velarx_types::holds_inline(threshold, e.size))
            .filter_map(|e| e.verity())
            .collect::<std::collections::BTreeSet<_>>();
        let lease = self.layer_lease(key).await?;
        let left = self.lacking(key, held.into_iter().collect()).await?;
        let staged = match left.is_empty() {
            true => Ok(Walked::default()),
            false => {
                walker
                    .stage_files(
                        &key.file_stem(),
                        layer,
                        (toc, toc_z),
                        left,
                        (Urgency::Wait, &|_| {}, &self.committed()),
                    )
                    .await
            }
        };
        staged.map(|_| lease)
    }

    /// A fetch of `key` failed: the next one reads the layer and opens the
    /// list again (a pull since may have changed how its registry is
    /// reached).
    async fn reach_again(&self, key: &LayerKey, walk: &WalkKey) {
        self.funnel.walkers.lock().await.remove(walk);
        self.funnel.layers.locked().remove(key);
    }

    /// The compressed tar-split of the lazily staged layer `key` (its table
    /// `toc`), which its start did without: fetched now and checked against
    /// the digest the table gives it.
    pub(crate) async fn lazy_tarsplit(
        &self,
        key: &LayerKey,
        toc: &Toc,
    ) -> ImageResult<bytes::Bytes> {
        let ctx = self.lazy_layer_ctx(key).await?;
        let fetched = async {
            let walker = self.lazy_walker((&ctx.walk, &ctx.manifest)).await?;
            let mut found = walker.probe(&ctx.desc, false, Parts::Tarsplit).await?;
            // (a fetcher of the list went during the probe, with the scope
            // of the pull: asked once more through a list opened anew, so
            // a fetcher that ended is followed by the one started now)
            if found.is_none() && walker.stale() {
                let walker = self.lazy_walker((&ctx.walk, &ctx.manifest)).await?;
                found = walker.probe(&ctx.desc, false, Parts::Tarsplit).await?;
            }
            found.ok_or_else(|| {
                ImageError::Layer(format!("layer {key}: no fetcher gave its tar-split"))
            })
        }
        .await;
        if fetched.is_err() {
            self.reach_again(key, &ctx.walk).await;
        }
        let ts_z = fetched?.ts_z;
        velarx_content::pull::chunked::check_tarsplit(toc, &ts_z)
            .map_err(|e| velarx_content::pull::chunked::naming(&ctx.desc.digest, e))?;
        Ok(ts_z.into())
    }

    /// The slot of the lease of `key` goes when nothing holds the lease nor
    /// waits for it (the table of a service that lives on does not grow
    /// with the layers it ever fetched into).
    pub(super) fn prune_lease(&self, key: &LayerKey) {
        let mut leases = self.funnel.leases.locked();
        let idle = leases.get(key).is_some_and(|slot| {
            Arc::strong_count(slot) == 1
                && slot.try_lock().is_ok_and(|held| held.upgrade().is_none())
        });
        if idle {
            leases.remove(key);
        }
    }

    /// The fetcher that staged the file `file` of the staged layer `key`, as
    /// this process's list of fetchers knows it.
    pub(crate) async fn lazy_fetcher_of(&self, key: &LayerKey, file: &str) -> Option<String> {
        let ctx = self.lazy_layer_ctx(key).await.ok()?;
        let walker = self
            .funnel
            .walkers
            .lock()
            .await
            .get(&ctx.walk)
            .map(|(_, w)| w.clone())?;
        walker.staged_by(&ctx.desc.digest.to_string(), file)
    }

    /// The collector removed the staged layers of `report`: the fetchers of
    /// their lists forget them, as for a layer a pull discarded.
    pub async fn forget_collected(&self, report: &super::super::GcReport) {
        for key in &report.staged_layers {
            self.forget_lazy(key).await;
        }
        self.forget_unused_lazy_access().await;
    }

    /// The pulls or layers of the staging went: the access no other needs
    /// goes ([`ImageService::prune_lazy_access`]).
    pub(crate) async fn forget_unused_lazy_access(&self) {
        let this = self.clone();
        if let Err(e) = blocking(move || this.prune_lazy_access()).await {
            warn!("Cannot drop the credentials of the lazy pulls that are gone: {e}");
        }
    }

    /// The staging of the layer `key` went: the fetchers of its list forget
    /// it, and what a fetch of it needs is read again next time.
    pub(crate) async fn forget_lazy(&self, key: &LayerKey) {
        self.funnel.windows.locked().remove(key);
        let ctx = self.funnel.layers.locked().remove(key);
        self.prune_lease(key);
        let Some(ctx) = ctx else { return };
        let walker = self
            .funnel
            .walkers
            .lock()
            .await
            .get(&ctx.walk)
            .map(|(_, w)| w.clone());
        if let Some(walker) = walker {
            walker.forget(&ctx.desc.digest.to_string()).await;
        }
        // (the list of fetchers of a repository no staged layer needs goes)
        let wanted = self
            .funnel
            .layers
            .locked()
            .values()
            .any(|c| c.walk == ctx.walk);
        if !wanted {
            self.funnel.walkers.lock().await.remove(&ctx.walk);
        }
    }

    /// The lease of the layer `key` for this process: taken once (waiting
    /// for another process that holds it), shared by every fetch of the
    /// layer while one runs.
    async fn layer_lease(
        &self,
        key: &LayerKey,
    ) -> ImageResult<Arc<velarx_content::pull::staged::LayerHeld>> {
        let slot = self.funnel.leases.locked().entry(*key).or_default().clone();
        let mut held = slot.lock().await;
        if let Some(lease) = held.upgrade() {
            return Ok(lease);
        }
        let (area, k) = (self.staging_area(), *key);
        let lease = Arc::new(blocking(move || Ok(area.lease_layer(&k)?)).await?);
        *held = Arc::downgrade(&lease);
        Ok(lease)
    }

    /// What a fetch of the staged layer `key` needs, from the staging area
    /// (its record) and the pull that names it (its descriptor).
    async fn lazy_layer_ctx(&self, key: &LayerKey) -> ImageResult<Arc<LayerCtx>> {
        let cached = self.funnel.layers.locked().get(key).cloned();
        if let Some(ctx) = cached {
            // (a collection of another process, which this one cannot be
            // told of, may have taken the layer away: what the service
            // remembers of it goes with it)
            if self
                .staging_area()
                .layer_dir(key)
                .join("layer.json")
                .exists()
            {
                return Ok(ctx);
            }
            self.forget_lazy(key).await;
        }
        let (area, k) = (self.staging_area(), *key);
        let ctx = blocking(move || {
            let layer = area
                .layer(&k)?
                .ok_or_else(|| ImageError::Storage(format!("layer {k} is not staged")))?;
            let name = k.to_string();
            let pull = area
                .pull_records()
                .find(|p| p.layers.contains(&name))
                .ok_or_else(|| ImageError::Layer(format!("no pull names the layer {k}")))?;
            let window = layer_has_window(&area, &name);
            let manifest: OciManifest = serde_json::from_str(&pull.manifest)?;
            let at = pull.layers.iter().position(|l| *l == name).unwrap_or(0);
            let mut desc = manifest
                .layers
                .get(at)
                .cloned()
                .ok_or_else(|| ImageError::Manifest(format!("the pull has no layer {at}")))?;
            // (one table of contents may be named by two blobs: the blob and
            // the repository are those of the last pull of the layer)
            if let Ok(blob) = layer.meta.blob.parse() {
                (desc.digest, desc.size) = (blob, layer.meta.size);
            }
            let repository = layer
                .meta
                .registry_ref
                .clone()
                .or_else(|| pull.registry_ref.clone())
                .ok_or_else(|| ImageError::Layer(format!("layer {k} names no repository")))?;
            let toc: Arc<Toc> = Arc::new(layer.toc()?);
            Ok::<_, ImageError>(LayerCtx {
                desc,
                files: std::sync::OnceLock::new(),
                profile: std::sync::OnceLock::new(),
                toc,
                // (the table this process fetches by, the staged one)
                toc_z: layer.toc_z()?.into(),
                walk: walk_key(repository, &layer.meta.reach),
                manifest: pull.manifest.into_bytes(),
                window,
            })
        })
        .await?;
        let ctx = Arc::new(ctx);
        self.funnel.layers.locked().insert(*key, ctx.clone());
        Ok(ctx)
    }

    /// The list of fetchers `walk` of this process, opened on first use.
    async fn lazy_walker(
        &self,
        (walk, manifest): (&WalkKey, &[u8]),
    ) -> ImageResult<Arc<StagedFetch>> {
        let mut walkers = self.funnel.walkers.lock().await;
        if let Some(w) = self.kept_walker(&walkers, walk) {
            return Ok(w);
        }
        let (epoch, walker) = self.open_lazy_walker((walk, manifest)).await?;
        walkers.insert(walk.clone(), (epoch, walker.clone()));
        Ok(walker)
    }

    /// The list `walk` of `walkers` if it was opened with the credentials of
    /// now and its connections work (a list whose connection failed lost
    /// its scopes: a peer that restarted is reached again by a list opened
    /// anew).
    fn kept_walker(
        &self,
        walkers: &HashMap<WalkKey, (u64, Arc<StagedFetch>)>,
        walk: &WalkKey,
    ) -> Option<Arc<StagedFetch>> {
        let epoch = self
            .funnel
            .access_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        walkers
            .get(walk)
            .filter(|(opened_with, w)| *opened_with == epoch && !w.stale())
            .map(|(_, w)| w.clone())
    }

    /// A list of fetchers of the repository of `walk`, and the number of the
    /// credentials it was opened with: the credentials a command gave for
    /// that repository, only to layers that were pulled with some, and the
    /// stored ones of the registry.
    async fn open_lazy_walker(
        &self,
        (walk, manifest): (&WalkKey, &[u8]),
    ) -> ImageResult<(u64, Arc<StagedFetch>)> {
        let epoch = self
            .funnel
            .access_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        let (repository, tls_verify, creds, _) = walk;
        let name = ImageReference::parse(repository)?.name();
        let given = (self.funnel.access.locked().get(&name))
            .map(|k| k.access.clone())
            .unwrap_or_default();
        // (what the pull brought and was not stored, the completion has to
        // bring again: a refusal of the access, which the completer of the
        // pull waits for, `needs-credentials`)
        let mut missing = Vec::new();
        if *creds && given.creds.is_none() && given.auths.is_empty() {
            missing.push("--creds or --authfile");
        }
        if walk.3 && given.certs.is_none() {
            missing.push("--cert-dir");
        }
        if !missing.is_empty() {
            return Err(ImageError::Unauthorized(format!(
                "the layers pulled from {repository} were pulled with {}, which are not stored: \
                 run `velarx image complete {} IMAGE`",
                match (*creds, walk.3) {
                    (true, true) => "credentials and certificates",
                    (true, false) => "credentials",
                    _ => "certificates",
                },
                missing.join(" ")
            )));
        }
        let given = RegistryAccess {
            creds: given.creds.filter(|_| *creds),
            auths: if *creds {
                given.auths
            } else {
                Default::default()
            },
            certs: given.certs.filter(|_| walk.3),
        };
        let walker = self
            .staged_fetch((repository, None), *tls_verify, Some(&given), manifest)
            .await?;
        Ok((epoch, walker))
    }

    /// A miss of the file `file_digest` of the staged layer `layer`: staged
    /// on demand through the funnel if neither the store nor the staging of
    /// the layer has it, then, when no fetch had it in flight, the files that
    /// follow it in the background (`ImageService::read_ahead`): the file.
    pub async fn fetch_lazy_file(
        &self,
        file_digest: &str,
        layer: &LayerKey,
    ) -> ImageResult<std::fs::File> {
        if let Some(file) = self.lazy_file(layer, file_digest)? {
            return Ok(file);
        }
        let joined = self
            .funnel
            .inflight
            .locked()
            .get(&(*layer, file_digest.to_string()))
            .is_some_and(|fl| fl.urgency >= Urgency::Ahead);
        self.stage_lazy(layer, vec![file_digest.to_string()], Urgency::OnDemand)
            .await?;
        if !joined {
            self.read_ahead(layer, file_digest).await;
        }
        self.lazy_file(layer, file_digest)?.ok_or_else(|| {
            ImageError::Layer(format!(
                "{file_digest} of layer {layer} was staged and is not there"
            ))
        })
    }

    /// Whether `digest` (an fs-verity digest) is a file of the table of
    /// contents of the staged layer `key`.
    pub async fn is_file_of_lazy_layer(&self, key: &LayerKey, digest: &str) -> ImageResult<bool> {
        let ctx = self.lazy_layer_ctx(key).await?;
        Ok(ctx.files().contains_key(digest))
    }

    /// The files that follow `digest` in the staged layer `key`, in the
    /// startup profile of its image when the file is in it, else in its
    /// directory (the window of `[pull] lazy_window_files` and `lazy_window_kib`,
    /// which starts small and grows with each miss of the layer), staged in the
    /// background after a miss (`ahead`): the next reads of the container
    /// find them, or join their fetch.  It never takes the place of a miss,
    /// and what fails is fetched again when it is read.
    /// The fetch of them is in flight when this returns: the next miss of
    /// one joins it.
    async fn read_ahead(&self, key: &LayerKey, digest: &str) {
        use velarx_content::pull::window;
        let ahead = window::Window::from_config(&self.pull_config);
        let setting = self.funnel.setting.locked().contains_key(key);
        if ahead.is_off() || setting {
            return;
        }
        // (the layer of an on-demand pull: the file that was read, alone)
        if !self.lazy_layer_ctx(key).await.is_ok_and(|ctx| ctx.window) {
            return;
        }
        let misses = {
            let mut windows = self.funnel.windows.locked();
            let misses = windows.entry(*key).or_default();
            *misses += 1;
            *misses - 1
        };
        let ahead = ahead.grown(misses);
        let Ok(ctx) = self.lazy_layer_ctx(key).await else {
            return;
        };
        let Some(&at) = ctx.files().get(digest) else {
            return;
        };
        let staged = velarx_storage::FileStore::new(self.staging_area().layer_files(key)).ok();
        // (a hint: a store that cannot say what it holds gets no read ahead)
        let wanted = |d: &str| match self.storage.holds(&[d.to_string()]) {
            Ok(held) => !held[0] && !staged.as_ref().is_some_and(|s| s.get_path(d).is_some()),
            Err(e) => {
                debug!("No read ahead of {d}: {e}");
                false
            }
        };
        let positions = ctx
            .profile
            .get()
            .and_then(|p| window::follow(p, ctx.files(), digest, ahead, wanted, &ctx.toc))
            .unwrap_or_else(|| window::select(&ctx.toc, at, ahead, wanted));
        let files: Vec<String> = positions
            .iter()
            .filter_map(|&i| ctx.toc.entries[i].verity())
            .collect();
        if files.is_empty() {
            return;
        }
        let (n, key) = (files.len(), *key);
        let fetch = self.stage_begin(&key, files, Urgency::Ahead);
        tokio::spawn(async move {
            match fetch.await {
                Ok(_) => debug!("Fetched {n} more files of layer {key}"),
                Err(e) => debug!("The files after a miss of layer {key}: {e}"),
            }
        });
    }

    /// The file `digest` of the staged layer `key`: the store's (whole, and
    /// opened from the store that has it), or the one in the staging of the
    /// layer.
    pub(crate) fn lazy_file(
        &self,
        key: &LayerKey,
        digest: &str,
    ) -> ImageResult<Option<std::fs::File>> {
        if self.storage.holds(&[digest.to_string()])?[0] {
            // (a file that an image holds is copied out of it: a reader of
            // the descriptor gets the file, not the image around it)
            let size = self.storage.open_file(digest)?.len;
            return Ok(Some(self.storage.open_object(digest, size)?));
        }
        Ok(
            velarx_storage::FileStore::new(self.staging_area().layer_files(key))
                .ok()
                .and_then(|s| s.get_path(digest))
                .and_then(|path| std::fs::File::open(path).ok()),
        )
    }
}
#[cfg(test)]
impl ImageService {
    /// What a fetch of the staged layer `key` finds when it is made: the
    /// layer's description and its list of fetchers, as if the layer had
    /// been read from the staging area and the list opened.
    pub(super) async fn with_lazy_walker(
        &self,
        key: &LayerKey,
        (desc, toc): (OciDescriptor, Toc),
        walker: Arc<StagedFetch>,
    ) {
        let walk: WalkKey = ("localhost/a".to_string(), true, false, false);
        self.funnel.layers.locked().insert(
            *key,
            Arc::new(LayerCtx {
                desc,
                files: std::sync::OnceLock::new(),
                profile: std::sync::OnceLock::new(),
                toc_z: zstd::bulk::compress(&serde_json::to_vec(&toc).unwrap(), 1)
                    .unwrap()
                    .into(),
                toc: Arc::new(toc),
                walk: walk.clone(),
                manifest: Vec::new(),
                window: true,
            }),
        );
        self.funnel.walkers.lock().await.insert(walk, (0, walker));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use velarx_storage::FileStore;
    use velarx_types::digest::{Algorithm, Digest};

    async fn service(tmp: &std::path::Path) -> ImageService {
        let db = velarx_db::Database::open_in_memory().await.unwrap();
        let pool = crate::storage_driver::Pool::at(tmp);
        ImageService::new(db, pool, tmp.join("pulls"), velarx_storage::VerityMode::Off).unwrap()
    }

    /// A fetch for a start that begins before the first pull of the engine
    /// service is added (a container made on the pull as it is made) is told
    /// to the completions as the others are.
    #[tokio::test]
    async fn a_start_before_the_first_pull_is_told() {
        let tmp = tempfile::tempdir().unwrap();
        let key = LayerKey::Whole(Digest::of(Algorithm::Sha256, b"layer"));
        let service = service(tmp.path()).await;
        assert!(StartGuard::new(&service, &key).starts.is_none());
        let service = service.serve_pulls();
        assert!(StartGuard::new(&service, &key).starts.is_some());
    }

    /// A fetch of files the store has needs no staged layer: another
    /// completion committed the layer and removed its staging.  A file it
    /// does not have of a layer that is not staged is an error the
    /// completion tries again on.
    #[tokio::test]
    async fn a_fetch_of_a_layer_that_went_asks_for_what_the_store_lacks_only() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service(tmp.path()).await;
        service.staging_area().create().unwrap();
        let key = LayerKey::Whole(Digest::of(Algorithm::Sha256, b"layer"));
        let file = FileStore::new(velarx_fuse::composefs::pool_dir(tmp.path()))
            .unwrap()
            .put(Algorithm::Sha256, b"in the store")
            .unwrap();
        let walked = service
            .stage_lazy(&key, vec![file], Urgency::Background)
            .await
            .unwrap();
        assert_eq!(walked.bytes, 0);
        let lacking = velarx_storage::fsverity_digest_of(Algorithm::Sha256, b"lacking");
        let e = service
            .stage_lazy(&key, vec![lacking], Urgency::Background)
            .await
            .unwrap_err();
        assert!(matches!(e, ImageError::Storage(_)), "{e}");
    }

    /// A file the image of a layer holds, which a read-only store has as an
    /// object too, is read as the file and nothing else: what the engine
    /// parses and hands over is its bytes, not the image around them.
    #[tokio::test]
    async fn a_file_an_image_holds_is_the_file_only() {
        let tmp = tempfile::tempdir().unwrap();
        let (own, ro) = (tmp.path().join("own"), tmp.path().join("ro"));
        let pool = crate::storage_driver::Pool::of(Arc::new(
            FileStore::new(velarx_fuse::composefs::pool_dir(&own))
                .unwrap()
                .with_additional(vec![velarx_fuse::composefs::pool_dir(&ro)]),
        ));
        std::fs::create_dir_all(&own).unwrap();
        let db = velarx_db::Database::open(own.join("db.sqlite"))
            .await
            .unwrap();
        let service = ImageService::new(
            db.clone(),
            pool,
            tmp.path().join("pulls"),
            Default::default(),
        )
        .unwrap();
        let file = FileStore::new(velarx_fuse::composefs::pool_dir(&ro))
            .unwrap()
            .put(Algorithm::Sha256, b"abc")
            .unwrap();
        let sha = |b: &[u8]| Digest::of(Algorithm::Sha256, b);
        let layer = LayerKey::Whole(sha(b"layer"));
        let image = velarx_fuse::composefs::layer_image_path(
            &velarx_fuse::composefs::pool_dir(&own),
            &layer.file_stem(),
        );
        std::fs::create_dir_all(image.parent().unwrap()).unwrap();
        let mut bytes = vec![b'.'; 100];
        bytes[40..43].copy_from_slice(b"abc");
        std::fs::write(&image, &bytes).unwrap();
        db.commit_layers(
            vec![velarx_db::LayerCommit {
                record: velarx_db::LayerRecord {
                    stream_size: Some(0),
                    inline: 4096,
                    key: layer,
                    blob: None,
                    diff_id: Some(sha(b"diff")),
                    other_diff_id: None,
                    size: 1,
                    status: velarx_db::LayerStatus::Ready,
                    created_at: "2026-01-01T00:00:00Z".into(),
                    registry_ref: None,
                    erofs: Some("sha256:a".into()),
                    owners: Some("[]".into()),
                },
                files: vec![],
                refs: vec![],
                chunks: vec![],
                toc_digest: sha(b"toc"),
                tarsplit: None,
                blob_checked: false,
                sealed: false,
                inlined: vec![velarx_db::InlinedFile {
                    digest: file.clone(),
                    offset: 40,
                    size: 3,
                }],
            }],
            vec![],
        )
        .await
        .unwrap();
        let held = service.lazy_file(&layer, &file).unwrap().unwrap();
        assert_eq!(held.metadata().unwrap().len(), 3);
        assert_eq!(std::io::read_to_string(&held).unwrap(), "abc");
    }

    /// A minimal 64-bit ELF program with the interpreter `interp` that
    /// needs the library `needed`.
    fn elf(interp: &str, needed: &str) -> Vec<u8> {
        let (interp_at, dyn_at) = (64 + 3 * 56, 64 + 3 * 56 + 32);
        assert!(interp.len() < 32);
        let str_at = dyn_at + 4 * 16;
        let mut out = vec![0u8; 64];
        out[..6].copy_from_slice(b"\x7fELF\x02\x01");
        out[32..40].copy_from_slice(&64u64.to_le_bytes());
        out[54..56].copy_from_slice(&56u16.to_le_bytes());
        out[56..58].copy_from_slice(&3u16.to_le_bytes());
        let total = (str_at + needed.len() + 2) as u64;
        for (kind, offset, size) in [
            (1u32, 0u64, total),
            (3, interp_at as u64, interp.len() as u64 + 1),
            (2, dyn_at as u64, 64),
        ] {
            out.extend(kind.to_le_bytes());
            out.extend(0u32.to_le_bytes());
            for v in [offset, offset, offset, size, size, 0] {
                out.extend(v.to_le_bytes());
            }
        }
        out.resize(interp_at, 0);
        out.extend(interp.bytes().chain([0]));
        out.resize(dyn_at, 0);
        let strsz = needed.len() as u64 + 2;
        for (tag, value) in [(5u64, str_at as u64), (10, strsz), (1, 1), (0, 0)] {
            out.extend(tag.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        out.push(0);
        out.extend(needed.bytes().chain([0]));
        out
    }

    /// The program a container runs, its interpreter and its library are
    /// staged while the container is made, before anything reads them.
    #[tokio::test]
    async fn the_program_of_a_container_and_its_loader_are_fetched() {
        use velarx_content::fakes::{Fake, Stages};
        use velarx_content::fetcher::fetch_client::FetchConn;
        use velarx_content::serve_fetch::LocalFetcher;
        let tmp = tempfile::tempdir().unwrap();
        let service = service(tmp.path()).await;
        let area = service.staging_area();
        area.create().unwrap();
        let key = LayerKey::Whole(Digest::of(Algorithm::Sha256, b"blob"));
        std::fs::create_dir_all(area.layer_dir(&key)).unwrap();
        std::fs::write(area.layer_dir(&key).join("layer.json"), b"{}").unwrap();
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("usr/bin/prog", elf("/lib/ld.so", "libc.so.6")),
            ("lib/ld.so", b"the loader".to_vec()),
            ("lib/libc.so.6", b"the library".to_vec()),
        ];
        let keyed: Vec<(String, Vec<u8>)> = files
            .iter()
            .map(|(_, body)| {
                let d = velarx_storage::fsverity_digest_of(Algorithm::Sha256, body);
                (Digest::parse_key(&d).unwrap().to_string(), body.clone())
            })
            .collect();
        let mut entries = vec![
            serde_json::json!({"name": "usr/", "type": "dir"}),
            serde_json::json!({"name": "usr/bin/", "type": "dir"}),
            serde_json::json!({"name": "lib/", "type": "dir"}),
        ];
        for ((name, body), (d, _)) in files.iter().zip(&keyed) {
            entries.push(serde_json::json!({
                "name": name, "type": "reg", "size": body.len(),
                "fsverity": velarx_storage::toc_value(&velarx_storage::to_toc(d).unwrap()),
            }));
        }
        let toc: Toc =
            serde_json::from_value(serde_json::json!({"version": 1, "entries": entries})).unwrap();
        let desc: OciDescriptor = serde_json::from_value(serde_json::json!({
            "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
            "digest": key.digest().to_string(),
            "size": 1,
        }))
        .unwrap();
        let registry = LocalFetcher::start(
            Arc::new(Fake::of(Stages::Right, keyed.clone(), Default::default())),
            velarx_content::activation::Limits::default(),
        )
        .unwrap();
        let manifest = br#"{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","size":2},"layers":[]}"#;
        let walker = StagedFetch::open(
            (
                Vec::new(),
                Some((
                    FetchConn::new(registry.connect().unwrap()).unwrap(),
                    std::time::Duration::from_secs(120),
                )),
                Vec::new(),
            ),
            &service.staging_dir,
            false,
            ("localhost/a", true),
            Some(b"{}"),
            manifest,
        )
        .await
        .unwrap();
        service.with_lazy_walker(&key, (desc, toc), walker).await;
        let pull = velarx_content::pull::staged::StagedPull {
            id: "id".into(),
            manifest_digest: Digest::of(Algorithm::Sha256, b"m"),
            config_digest: Digest::of(Algorithm::Sha256, b"c"),
            manifest: String::new(),
            config: String::new(),
            layers: vec![key.to_string()],
            tags: Vec::new(),
            digest_names: Vec::new(),
            pulls: Vec::new(),
            registry_ref: None,
            started_at: String::new(),
        };
        service.fetch_program(&pull, "prog".into(), None);
        let staged = || {
            keyed
                .iter()
                .all(|(d, _)| service.lazy_file(&key, d).unwrap().is_some())
        };
        for _ in 0..500 {
            if staged() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            staged(),
            "the program, its interpreter and its library are staged"
        );
    }

    /// A layer with one file, a fetcher that has it and the service that
    /// holds both (the files of a start are read from this layer).
    async fn start_rig(
        dir: &std::path::Path,
    ) -> (
        ImageService,
        LayerKey,
        String,
        OciDescriptor,
        Toc,
        velarx_content::serve_fetch::LocalFetcher,
    ) {
        start_rig_with(dir, None).await
    }

    /// [`start_rig`], `meanwhile` done to the file the fetcher stages before
    /// it says so.
    async fn start_rig_with(
        dir: &std::path::Path,
        meanwhile: Option<velarx_content::fakes::Meanwhile>,
    ) -> (
        ImageService,
        LayerKey,
        String,
        OciDescriptor,
        Toc,
        velarx_content::serve_fetch::LocalFetcher,
    ) {
        use velarx_content::fakes::{Fake, Stages};
        use velarx_content::fetcher::fetch_client::FetchConn;
        use velarx_content::serve_fetch::LocalFetcher;
        let service = service(dir).await;
        let area = service.staging_area();
        area.create().unwrap();
        let key = LayerKey::Whole(Digest::of(Algorithm::Sha256, b"blob"));
        std::fs::create_dir_all(area.layer_dir(&key)).unwrap();
        std::fs::write(area.layer_dir(&key).join("layer.json"), b"{}").unwrap();
        let body = b"root:x:0:0".to_vec();
        let file = velarx_storage::fsverity_digest_of(Algorithm::Sha256, &body);
        let file = Digest::parse_key(&file).unwrap().to_string();
        let toc: Toc = serde_json::from_value(serde_json::json!({
            "version": 1,
            "entries": [{"name": "etc/", "type": "dir"}, {
                "name": "etc/passwd", "type": "reg", "size": body.len(),
                "fsverity": velarx_storage::toc_value(&velarx_storage::to_toc(&file).unwrap()),
            }],
        }))
        .unwrap();
        let desc: OciDescriptor = serde_json::from_value(serde_json::json!({
            "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
            "digest": key.digest().to_string(),
            "size": 1,
        }))
        .unwrap();
        let fake = Fake::new(Stages::Right, &file, &body, Default::default());
        let registry = LocalFetcher::start(
            Arc::new(match meanwhile {
                Some(meanwhile) => fake.meanwhile(meanwhile),
                None => fake,
            }),
            velarx_content::activation::Limits::default(),
        )
        .unwrap();
        let manifest = br#"{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","size":2},"layers":[]}"#;
        let walker = StagedFetch::open(
            (
                Vec::new(),
                Some((
                    FetchConn::new(registry.connect().unwrap()).unwrap(),
                    std::time::Duration::from_secs(120),
                )),
                Vec::new(),
            ),
            &service.staging_dir,
            false,
            ("localhost/a", true),
            Some(b"{}"),
            manifest,
        )
        .await
        .unwrap();
        service
            .with_lazy_walker(&key, (desc.clone(), toc.clone()), walker)
            .await;
        assert!(service.lazy_file(&key, &file).unwrap().is_none());
        (service, key, file, desc, toc, registry)
    }

    /// The completion of another image that shares the file commits it
    /// after the fetcher staged it into this layer and before the fetch
    /// checked it: it is linked into the store, then its staged name goes.
    /// The fetch is done (the file is the store's), the fetcher is not
    /// blamed for a file it did stage.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_another_completion_committed_meanwhile_is_staged() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = velarx_fuse::composefs::pool_dir(tmp.path());
        let commit: velarx_content::fakes::Meanwhile = Arc::new(move |dir, rel, _key| {
            let bytes = std::fs::read(velarx_sys::fd::proc_str(dir) + "/" + rel).unwrap();
            FileStore::new(&pool)
                .unwrap()
                .put(Algorithm::Sha256, &bytes)
                .unwrap();
            rustix::fs::unlinkat(dir, rel, rustix::fs::AtFlags::empty()).unwrap();
        });
        let (service, key, file, _, _, _registry) = start_rig_with(tmp.path(), Some(commit)).await;
        service
            .stage_lazy(&key, vec![file.clone()], Urgency::Background)
            .await
            .unwrap();
        let mut read = String::new();
        std::io::Read::read_to_string(
            &mut service.lazy_file(&key, &file).unwrap().unwrap(),
            &mut read,
        )
        .unwrap();
        assert_eq!(read, "root:x:0:0");
    }

    fn pulled_from() -> PulledFrom {
        PulledFrom {
            repository: "localhost/a".into(),
            reach: velarx_db::LayerReach {
                tls_verify: true,
                creds: false,
                certs: false,
            },
            manifest: Vec::new(),
        }
    }

    /// The files a start reads are staged in the background while the
    /// layer's window waits for them.
    #[tokio::test]
    async fn the_start_set_is_staged_and_the_window_waits_for_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (service, key, file, desc, toc, _registry) = start_rig(tmp.path()).await;
        let profile = futures::future::ready(vec![file.clone()]);
        let toc_z = zstd::bulk::compress(&serde_json::to_vec(&toc).unwrap(), 1).unwrap();
        let layers = vec![(key, desc, Arc::new(toc), toc_z.into())];
        let config = velarx_types::OciImageConfig::default();
        let first = plan_start_set(&layers, &config, &[]);
        assert_eq!(first, [[file.clone()]]);
        service
            .fetch_start_set(
                (layers, pulled_from()),
                async { None },
                (first, config),
                Some(profile),
                velarx_proto::lazy::LazyPolicy::Progressive,
            )
            .await;
        // (a read of the file joins the fetch begun above)
        assert!(service
            .funnel
            .inflight
            .lock()
            .unwrap()
            .contains_key(&(key, file.clone())));
        assert!(service.funnel.setting.lock().unwrap().contains_key(&key));
        service
            .stage_lazy(&key, vec![file.clone()], Urgency::OnDemand)
            .await
            .unwrap();
        assert!(service.lazy_file(&key, &file).unwrap().is_some());
        for _ in 0..100 {
            if service.funnel.setting.lock().unwrap().is_empty() {
                // (the window of the layer follows the profile now)
                let ctx = service.funnel.layers.lock().unwrap()[&key].clone();
                assert_eq!(ctx.profile.get().map(|p| &p[..]), Some(&[file.clone()][..]));
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the start set never ended");
    }

    /// An on-demand pull stages nothing a container did not read: no start
    /// set, no startup profile, and the layer has no window.
    #[tokio::test]
    async fn an_on_demand_pull_fetches_no_start_set_and_its_layer_has_no_window() {
        let tmp = tempfile::tempdir().unwrap();
        let (service, key, file, desc, toc, _registry) = start_rig(tmp.path()).await;
        let toc_z = zstd::bulk::compress(&serde_json::to_vec(&toc).unwrap(), 1).unwrap();
        let layers = vec![(key, desc, Arc::new(toc), toc_z.into())];
        let config = velarx_types::OciImageConfig::default();
        let first = plan_start_set(&layers, &config, &[]);
        assert_eq!(first, [[file.clone()]]);
        let profile = futures::future::ready(vec![file.clone()]);
        // (the rig's layer, made as a progressive pull's, is the pull's now)
        service.funnel.layers.locked().remove(&key);
        service
            .fetch_start_set(
                (layers, pulled_from()),
                async { None },
                (first, config),
                Some(profile),
                velarx_proto::lazy::LazyPolicy::OnDemand,
            )
            .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(service.funnel.inflight.lock().unwrap().is_empty());
        assert!(service.funnel.setting.lock().unwrap().is_empty());
        assert!(service.lazy_file(&key, &file).unwrap().is_none());
        let ctx = service.funnel.layers.lock().unwrap()[&key].clone();
        assert!(!ctx.window && ctx.profile.get().is_none());
        // (the window of a miss is off: the read file is the only one)
        service.read_ahead(&key, &file).await;
        assert!(service.funnel.inflight.lock().unwrap().is_empty());
        // (a progressive pull of the layer gives it its window)
        let layers = vec![(key, ctx.desc.clone(), ctx.toc.clone(), ctx.toc_z.clone())];
        service
            .fetch_start_set(
                (layers, pulled_from()),
                async { None },
                (Vec::new(), velarx_types::OciImageConfig::default()),
                None::<futures::future::Ready<Vec<String>>>,
                velarx_proto::lazy::LazyPolicy::Progressive,
            )
            .await;
        assert!(service.funnel.layers.lock().unwrap()[&key].window);
    }

    fn staged_pull(n: u8, layers: &[&str]) -> velarx_content::pull::staged::StagedPull {
        let digest = |n: u8| Digest::of(Algorithm::Sha256, &[n]);
        velarx_content::pull::staged::StagedPull {
            id: digest(n).hex().to_string(),
            manifest_digest: digest(n),
            config_digest: digest(n + 100),
            manifest: "{}".into(),
            config: "{}".into(),
            layers: layers.iter().map(|l| l.to_string()).collect(),
            tags: Vec::new(),
            digest_names: Vec::new(),
            pulls: Vec::new(),
            registry_ref: None,
            started_at: "2026-01-01T00:00:00+00:00".into(),
        }
    }

    /// The window of a layer comes from the pulls that name it: not from
    /// the ones that do not, and a pull whose state cannot be read counts as
    /// a progressive one.
    #[test]
    fn the_window_of_a_layer_is_decided_by_the_pulls_that_name_it() {
        use velarx_content::pull::staged::Staging;
        let tmp = tempfile::tempdir().unwrap();
        let area = Staging::new(tmp.path());
        let (a, b) = (
            staged_pull(1, &["toc:a", "toc:shared"]),
            staged_pull(2, &["toc:b", "toc:shared"]),
        );
        area.publish_pull_as(&a, velarx_proto::lazy::LazyPolicy::OnDemand)
            .unwrap();
        // (a progressive pull of another image, which does not name `toc:a`)
        area.publish_pull_as(&b, velarx_proto::lazy::LazyPolicy::Progressive)
            .unwrap();
        assert!(
            !layer_has_window(&area, "toc:a"),
            "the pull of toc:b gave it a window"
        );
        assert!(layer_has_window(&area, "toc:b"));
        assert!(layer_has_window(&area, "toc:shared"));
        assert!(!layer_has_window(&area, "toc:none"));
        // (the state of the pull that gives the window cannot be read)
        std::fs::write(area.image_dir(&b.id).join("state.json"), b"not json").unwrap();
        assert!(area.state(&b.id).is_err());
        assert!(layer_has_window(&area, "toc:b"));
        assert!(!layer_has_window(&area, "toc:a"));
    }

    fn published(area: &velarx_content::pull::staged::Staging, tags: &[(&str, &str)]) -> String {
        let mut pull = staged_pull(1, &[]);
        pull.tags = tags
            .iter()
            .map(|(r, t)| velarx_content::pull::staged::StagedTag {
                repository: r.to_string(),
                tag: t.to_string(),
            })
            .collect();
        area.publish_pull(&pull).unwrap();
        pull.id
    }

    fn creds(user_password: &str) -> RegistryAccess {
        RegistryAccess {
            creds: Some(velarx_registry::Credentials::parse_creds(user_password).unwrap()),
            ..Default::default()
        }
    }

    /// An id, or a prefix of one, is an id also when a pull has a tag that
    /// reads as it: the pull is known under two repositories, and `--creds`
    /// are not for one of them.
    #[tokio::test]
    async fn an_id_names_no_repository_for_creds() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service(tmp.path()).await;
        let area = service.staging_area();
        let hex = Digest::of(Algorithm::Sha256, &[1]).hex().to_string();
        let id = published(&area, &[("library/sha256", &hex), ("example.com/b", "t")]);
        let refused = |reference: &str| {
            let e = service
                .set_lazy_access(&id, reference, &creds("a:b"))
                .unwrap_err();
            assert!(matches!(e, ImageError::Invalid(_)), "{reference}: {e}");
        };
        // (read as the repository `library/sha256` and its tag, it is one the
        // pull has)
        refused(&format!("sha256:{hex}"));
        assert!(service.funnel.access.locked().is_empty());
        // (a name of the repository is not an id)
        service
            .set_lazy_access(&id, &format!("library/sha256:{hex}"), &creds("a:b"))
            .unwrap();
    }

    /// The entries of an auth file for other registries do not take the
    /// place of the ones an earlier command gave for the registry of a layer.
    #[tokio::test]
    async fn an_auth_file_for_others_keeps_the_entries_for_a_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service(tmp.path()).await;
        let area = service.staging_area();
        let key = LayerKey::Toc(Digest::of(Algorithm::Sha256, b"layer"));
        let mut pull = staged_pull(1, &[&key.to_string()]);
        pull.tags = vec![velarx_content::pull::staged::StagedTag {
            repository: "example.com/b".into(),
            tag: "t".into(),
        }];
        area.publish_pull(&pull).unwrap();
        area.publish_layer(&velarx_content::pull::staged::NewLayer {
            meta: velarx_content::pull::staged::StagedLayerMeta {
                key: key.to_string(),
                blob: Digest::of(Algorithm::Sha256, b"blob").to_string(),
                size: 1,
                registry_ref: Some("example.com/a:t".into()),
                reach: velarx_db::LayerReach {
                    tls_verify: true,
                    creds: true,
                    certs: false,
                },
                erofs: "sha256:00".into(),
                owners: "[[0],[0]]".into(),
                inline: 0,
                inlined: Vec::new(),
                created_at: String::new(),
            },
            tarsplit: b"ts",
            toc_z: b"tz",
        })
        .unwrap();
        let entry = |key: &str| RegistryAccess {
            auths: [(
                key.to_string(),
                velarx_registry::Credentials::parse_creds("u:p").unwrap(),
            )]
            .into(),
            ..Default::default()
        };
        service
            .set_lazy_access(&pull.id, "example.com/b:t", &entry("example.com/a"))
            .unwrap();
        service
            .set_lazy_access(&pull.id, "example.com/b:t", &entry("example.com/c"))
            .unwrap();
        let kept = service.funnel.access.locked();
        assert!(kept["example.com/a"]
            .access
            .auths
            .contains_key("example.com/a"));
        // (and for the repository the command names)
        let own = &kept["example.com/b"].access.auths;
        assert!(own.contains_key("example.com/a") && own.contains_key("example.com/c"));
    }

    /// The entry of an auth file that a command gives by the id of a pull
    /// replaces the older one of the same key for a repository that a
    /// command named, which keeps its own `--creds`.
    #[tokio::test]
    async fn an_auth_file_by_id_renews_the_entries_of_a_named_repository() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service(tmp.path()).await;
        let area = service.staging_area();
        let key = LayerKey::Toc(Digest::of(Algorithm::Sha256, b"layer"));
        let mut pull = staged_pull(1, &[&key.to_string()]);
        pull.tags = ["a", "b"]
            .map(|r| velarx_content::pull::staged::StagedTag {
                repository: format!("example.com/{r}"),
                tag: "t".into(),
            })
            .to_vec();
        area.publish_pull(&pull).unwrap();
        area.publish_layer(&velarx_content::pull::staged::NewLayer {
            meta: velarx_content::pull::staged::StagedLayerMeta {
                key: key.to_string(),
                blob: Digest::of(Algorithm::Sha256, b"blob").to_string(),
                size: 1,
                registry_ref: Some("example.com/a:t".into()),
                reach: velarx_db::LayerReach {
                    tls_verify: true,
                    creds: true,
                    certs: false,
                },
                erofs: "sha256:00".into(),
                owners: "[[0],[0]]".into(),
                inline: 0,
                inlined: Vec::new(),
                created_at: String::new(),
            },
            tarsplit: b"ts",
            toc_z: b"tz",
        })
        .unwrap();
        let file = |password: &str| RegistryAccess {
            auths: [(
                "example.com/a".to_string(),
                velarx_registry::Credentials::parse_creds(&format!("u:{password}")).unwrap(),
            )]
            .into(),
            ..Default::default()
        };
        let named = RegistryAccess {
            creds: Some(velarx_registry::Credentials::parse_creds("alice:secret").unwrap()),
            ..file("old")
        };
        service
            .set_lazy_access(&pull.id, "example.com/a:t", &named)
            .unwrap();
        service
            .set_lazy_access(&pull.id, &pull.id, &file("new"))
            .unwrap();
        let kept = service.funnel.access.locked();
        let own = &kept["example.com/a"].access;
        assert_eq!(own.auths["example.com/a"].password, "new");
        assert_eq!(own.creds.as_ref().unwrap().username, "alice");
    }

    /// What a command gives is kept in the store of the service manager, a
    /// service of the next engine has it from there, and it goes with the
    /// last pull of its repository.
    #[tokio::test]
    async fn the_access_outlives_the_engine_in_the_store_and_goes_with_the_pulls() {
        use std::os::unix::net::UnixDatagram;
        use velarx_wire::sdnotify::receive_with_fds;
        let tmp = tempfile::tempdir().unwrap();
        let notify = tmp.path().join("notify");
        let manager = UnixDatagram::bind(&notify).unwrap();
        let first = service(tmp.path()).await;
        let area = first.staging_area();
        let id = published(&area, &[("example.com/a", "t")]);
        first
            .keep_lazy_access_in(super::super::AccessStore::new(
                Some(notify.clone().into()),
                None,
            ))
            .unwrap();
        first
            .set_lazy_access(&id, "example.com/a:t", &creds("alice:s3cr3t"))
            .unwrap();
        let (state, mut fds) = receive_with_fds(&manager).unwrap();
        assert_eq!(state, "FDSTORE=1\nFDNAME=velarx-lazy-access.1\nFDPOLL=0");

        // (the next engine, passed what the manager kept)
        let next = super::super::AccessStore::new(
            Some(notify.into()),
            Some(super::super::StoredAccess {
                number: 1,
                fd: fds.pop().unwrap(),
            }),
        );
        let again = service(tmp.path()).await;
        assert_eq!(again.keep_lazy_access_in(next).unwrap(), 1);
        let kept = again.funnel.access.locked()["example.com/a"].access.clone();
        assert_eq!(kept.creds.unwrap().password, "s3cr3t");
        assert_eq!(again.lazy_access_passed_on().unwrap().unwrap().number, 1);

        // (the pull went: nothing is kept for its repository)
        area.remove_pull(&id).unwrap();
        again.forget_unused_lazy_access().await;
        assert!(again.funnel.access.locked().is_empty());
        let (state, _) = receive_with_fds(&manager).unwrap();
        assert_eq!(state, "FDSTOREREMOVE=1\nFDNAME=velarx-lazy-access.1");
        assert!(again.lazy_access_passed_on().unwrap().is_none());
    }

    /// The access of the repositories no staged pull comes from is not
    /// taken back at a start.
    #[tokio::test]
    async fn a_start_takes_back_only_the_access_of_pulls_still_staged() {
        let tmp = tempfile::tempdir().unwrap();
        let service = service(tmp.path()).await;
        let area = service.staging_area();
        published(&area, &[("example.com/a", "t")]);
        let (a, gone) = (creds("alice:of-a"), creds("bob:of-gone"));
        let store = super::super::AccessStore::new(None, None);
        store
            .keep(&std::collections::BTreeMap::from([
                ("example.com/a", &a),
                ("example.com/gone", &gone),
            ]))
            .unwrap();
        let next = super::super::AccessStore::new(None, store.passed_on().unwrap());
        assert_eq!(service.keep_lazy_access_in(next).unwrap(), 1);
        let kept = service.funnel.access.locked();
        assert_eq!(Vec::from_iter(kept.keys()), ["example.com/a"]);
        drop(kept);
        assert!(service
            .keep_lazy_access_in(super::super::AccessStore::new(None, None))
            .is_err());
    }
}
