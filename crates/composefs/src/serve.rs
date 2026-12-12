// SPDX-License-Identifier: Apache-2.0
//! The composefs file system of the monitor: the EROFS images of the layers
//! of one container's image served by FUSE, a directory per layer, for the
//! engine to make the overlay of.
//!
//! The storage driver asks for it for the containers whose layers the kernel
//! does not mount (rootless, `squash`, a kernel mount that failed) and for
//! every image that is still being pulled (lazy).  The engine opens and
//! measures the images and the directories of the objects, mounts the FUSE
//! file system (`velarx_fuse::detached`, a mount that no path names) and
//! makes the job ([`Spec`], `velarx_wire::fsserve`): the server works on those
//! descriptors only.  For a lazy image it also asks for the files the store
//! lacks as the container reads them: the engine passes the indexes of the
//! layers and the directory of the startup profile, and the socket of the
//! engine that holds the pull and the token of each staged layer
//! ([`LazySpec`]), which it asks (`org.velarx.ImageFetch`, `crate::lazy`); it
//! knows no fetcher.  The file system lives as long as what the engine makes
//! of it does (the overlay, the mounts cloned from it, the processes in it):
//! when the last reference goes the kernel ends the FUSE session and the
//! server is done.  Nobody tells it to stop, and it has no mount to unmount.

use crate::lazy::LazyLoader;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use velarx_fuse::erofs_tree::{Layer, Layers, Stubs};
use velarx_fuse::verity::Verity;
use velarx_fuse::{IdTranslate, ImageMounts};
use velarx_runtime::monitor::fsserve::{Prepared, Serving};
use velarx_runtime::monitor::{fetch_thread, fuse_thread, Fetching};
use velarx_storage::VerityMode;

/// The name of this provider ([`velarx_wire::fsserve::Job::provider`]).
pub const NAME: &str = "composefs";

/// The log of a server, in the directory of its container: what the server
/// says (the links of the chain of trust a refused open of the file system
/// breaks, a profile it cannot keep) is appended to it.
pub const LOG_FILE: &str = "image-server.log";

/// What the server is told: its descriptors are `/dev/fuse`, then the images
/// (the lowest layer first), then, for a lazy image, the index of each layer
/// (the lowest first) and the directory of the startup profile if it has
/// one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Spec {
    /// The keys of the layers, the lowest first, one image for each.
    pub layers: Vec<String>,
    /// The owners of the files of the layers (uids, gids).
    pub owners: (Vec<u32>, Vec<u32>),
    /// The store whose objects the FUSE file system reads, with the read-only
    /// stores behind it.
    pub store: PathBuf,
    pub more_stores: Vec<PathBuf>,
    /// How the owners are shown (as the mount was made: with a translation
    /// every user may use it).
    pub translate: IdTranslate,
    /// The overlay uses the extended attributes of a user namespace.
    pub userxattr: bool,
    /// The `verity` option of the overlay, and of what the FUSE file system
    /// checks of the files it opens: `off`, `on` or `require`.
    pub verity: String,
    /// The digests are enforced.
    pub enforce: bool,
    /// The overlay follows the stubs of its lowest layer only
    /// (`Stubs::Lowest`).
    pub lowest_stubs: bool,
    /// The image is being pulled: some of its files are not in the store, and
    /// the server fetches them.
    #[serde(default)]
    pub lazy: Option<LazySpec>,
}

/// What the server asks for the files an image lacks with
/// (`crate::lazy`), and the startup profile of the image.
#[derive(Clone, Serialize, Deserialize)]
pub struct LazySpec {
    /// The id of the image, the startup profile's.
    pub image_id: String,
    /// The staging directory of the store (`staging`): the staging
    /// directories of the layers (`layers/<stem>/files`) have the files
    /// fetched for the image.
    pub staging: PathBuf,
    /// `[pull]`: the startup profile.
    pub pull: velarx_config::PullConfig,
    /// `[storage] fsverity` and `fsverity_require`.
    pub fsverity: (bool, bool),
    /// The socket of the engine service of the store
    /// (`velarx_content::imagefetch::socket`).
    pub proxy: PathBuf,
    /// The token of each staged layer of the image, by the key of the layer:
    /// what the engine asks to scope a connection to the layer.  A layer
    /// that is complete has none; its files are in the store.
    pub tokens: HashMap<String, String>,
    /// The name of the startup profile in the directory that follows the
    /// indexes; none: the image has no profile.
    pub profile: Option<String>,
}

/// (the tokens are not shown)
impl std::fmt::Debug for LazySpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazySpec")
            .field("image_id", &self.image_id)
            .field("staging", &self.staging)
            .field("fsverity", &self.fsverity)
            .field("proxy", &self.proxy)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl Spec {
    /// The descriptors after `/dev/fuse`: the images, then those of a lazy
    /// image.
    pub fn descriptors(&self) -> usize {
        let lazy = self
            .lazy
            .as_ref()
            .map_or(0, |l| self.layers.len() + usize::from(l.profile.is_some()));
        self.layers.len() + lazy
    }

    fn stubs(&self) -> Stubs {
        match self.lowest_stubs {
            true => Stubs::Lowest,
            false => Stubs::Every,
        }
    }
}

/// What the engine needs of the overlay it makes of the file system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayPlan {
    /// The files the layers lack are in the `data` directory of the mount, the
    /// one data-only layer of the overlay (the others are the directories of
    /// the job).
    pub through_fuse: bool,
    /// The `verity` option of the overlay.
    pub verity: String,
}

/// What the overlay over the file system of `spec` is made with, `datas` the
/// directories of its data-only layers (the objects of the stores, and for a
/// lazy image the files fetched for it last).
pub fn overlay_plan(spec: &Spec, datas: &[OwnedFd]) -> OverlayPlan {
    let measured = measured(spec, datas);
    let through_fuse = data_through_fuse(spec, spec.stubs(), measured);
    OverlayPlan {
        through_fuse,
        verity: overlay_verity(spec, through_fuse, measured).to_string(),
    }
}

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// The mode of the files the FUSE file system opens: `verity` of the
/// overlay, strictly where every file must be checked (`require`).
fn fuse_verity(verity: &str, require: bool) -> VerityMode {
    match (require, verity) {
        (true, _) | (false, "require") => VerityMode::Require,
        (false, "on") => VerityMode::On,
        (false, _) => VerityMode::Off,
    }
}

/// The checks of the FUSE file system on the files it opens, for the mounts
/// made from now on.
fn set_verity(mounts: &ImageMounts, verity: &str, require: bool, enforce: bool) {
    let verity = Verity::new(Default::default(), fuse_verity(verity, require || enforce));
    mounts.set_verity(Arc::new(match enforce {
        true => verity.enforced(),
        false => verity,
    }));
}

/// The provider of the monitor ([`velarx_runtime::monitor::fsserve`]): the
/// descriptors of the job taken apart, and the connections of a lazy image
/// opened by a process forked while this one has one thread.
pub fn prepare(spec: serde_json::Value, fds: Vec<OwnedFd>) -> io::Result<Box<dyn Prepared>> {
    let spec: Spec = serde_json::from_value(spec).map_err(|e| io_err(format!("the job: {e}")))?;
    let mut given = split(&spec, fds)?;
    // (one thread so far: the process the connections come through is forked
    // now)
    given.connector = spec
        .lazy
        .as_ref()
        .map(|l| velarx_sys::connector::Connector::start(&l.proxy).map(Arc::new))
        .transpose()?;
    Ok(Box::new(Job { spec, given }))
}

/// A job that is prepared.
struct Job {
    spec: Spec,
    given: Given,
}

/// The mounts that are served.
struct Mounted(ImageMounts);

impl Serving for Mounted {
    fn confine_caller(&self) -> io::Result<()> {
        self.0.confine_caller()
    }

    fn wait(self: Box<Self>) {
        // (the session of the FUSE file system ends with the file system, and
        // the startup profile is saved)
        self.0.wait_detached();
    }

    fn saver(&self) -> Box<dyn FnOnce() + Send> {
        Box::new(self.0.profile_saver())
    }
}

impl Prepared for Job {
    fn start(self: Box<Self>) -> io::Result<Box<dyn Serving>> {
        let Job { spec, given } = *self;
        let (mounts, peers) = serve(&spec, given)?;
        // The profile of the peers is asked for by a thread of its own, made
        // before the calling thread is confined (it asks the engine).
        if let Some(ask) = peers {
            ask.start();
        }
        Ok(Box::new(Mounted(mounts)))
    }
}

/// What the descriptors of a job are.
struct Given {
    /// The `/dev/fuse` of the mount.
    device: OwnedFd,
    /// The images, the lowest first.
    images: Vec<OwnedFd>,
    /// The index of each layer, the lowest first (lazy).
    indexes: Vec<File>,
    /// The directory of the startup profile (lazy).
    profile_dir: Option<OwnedFd>,
    /// The connections to the engine (lazy): made by a process forked
    /// before the server has threads, which looks up no socket by name
    connector: Option<Arc<velarx_sys::connector::Connector>>,
}

/// The descriptors of the job by what they are.
fn split(spec: &Spec, mut fds: Vec<OwnedFd>) -> io::Result<Given> {
    if fds.len() != 1 + spec.descriptors() {
        return Err(io_err(format!(
            "{} descriptors for {} layers{}",
            fds.len(),
            spec.layers.len(),
            if spec.lazy.is_some() {
                ", and the indexes and profile of a lazy image"
            } else {
                ""
            }
        )));
    }
    let profile_dir = match &spec.lazy {
        Some(l) if l.profile.is_some() => fds.pop(),
        _ => None,
    };
    let indexes = match &spec.lazy {
        Some(_) => fds
            .split_off(1 + spec.layers.len())
            .into_iter()
            .map(File::from)
            .collect(),
        None => Vec::new(),
    };
    let images = fds.split_off(1);
    let device = fds.pop().ok_or_else(|| io_err("no /dev/fuse"))?;
    Ok(Given {
        device,
        images,
        indexes,
        profile_dir,
        connector: None,
    })
}

/// The images served on the `/dev/fuse` of the job, a directory per layer.
fn serve(spec: &Spec, mut given: Given) -> io::Result<(ImageMounts, Option<AskPeers>)> {
    let mut store = velarx_storage::FileStore::new(&spec.store).map_err(io_err)?;
    store = store.with_additional(spec.more_stores.clone());
    let store = Arc::new(store);
    let mounts = ImageMounts::new(store.clone());
    // (the sessions read what the container's processes ask for)
    mounts.set_confinement(Arc::new(|read: &[PathBuf]| fuse_thread(read)));
    let require = spec.lazy.as_ref().is_some_and(|l| l.fsverity.1);
    set_verity(&mounts, &spec.verity, require, spec.enforce);
    let mut peers = None;
    let mut indexes = None;
    if let Some(lazy) = &spec.lazy {
        peers = start_lazy(spec, lazy, &given, &store, &mounts)?;
        indexes = Some(
            given
                .indexes
                .iter()
                .map(velarx_fuse::erofs_tree::Index::open_file)
                .collect::<io::Result<Vec<_>>>()?,
        );
    }
    let layers = std::mem::take(&mut given.images)
        .into_iter()
        .zip(&spec.layers)
        .map(|(fd, key)| {
            let name = PathBuf::from(format!("of the layer {key}"));
            Layer::of_checked_file(File::from(fd), &name)
        })
        .collect::<io::Result<Vec<_>>>()?;
    let tree = Layers::new(layers, indexes, spec.userxattr, spec.stubs());
    mounts
        .serve_detached(
            given.device,
            Arc::new(tree),
            spec.layers.clone(),
            spec.owners.clone(),
            Some(&spec.translate),
        )
        .map_err(io_err)?;
    Ok((mounts, peers))
}

/// The device of the directory `fd`.
fn device(fd: &OwnedFd) -> Option<u64> {
    rustix::fs::fstat(fd).ok().map(|st| st.st_dev)
}

/// Whether every file of the data-only layers has the fs-verity the kernel
/// checks: the objects of the stores; the files the store lacks, which come
/// from the staging of the fetches, only from a staging on the file system
/// of the store where the store has fs-verity (a file fetched there gets its
/// name only with fs-verity).
fn measured(spec: &Spec, datas: &[OwnedFd]) -> bool {
    spec.lazy.is_none()
        || (spec.verity != "off"
            && datas
                .first()
                .zip(datas.last())
                .is_some_and(|(objects, files)| {
                    let dev = device(files);
                    dev.is_some() && dev == device(objects)
                }))
}

/// Every file must be checked (`fsverity_require`) and the overlay cannot
/// check all of those of an image that is not all in the stores
/// (`measured`): the files are opened by the FUSE file system, which checks
/// them.  Also where the overlay follows the stubs of its lowest layer only
/// (`Stubs::Lowest`): the files of the layers above are served and checked by
/// the FUSE file system, those of the lowest go the same way.
fn data_through_fuse(spec: &Spec, stubs: Stubs, measured: bool) -> bool {
    spec.lazy
        .as_ref()
        .is_some_and(|l| l.fsverity.1 && (stubs == Stubs::Lowest || !measured))
}

/// The `verity` option of the overlay whose files the store lacks come from
/// the staging of the fetches, or else from the FUSE `data` directory: the
/// engine's (off, on or require) where every file of the data-only layers
/// has the fs-verity the kernel checks (`measured`), else `off`: the files of
/// the FUSE file system have none for the kernel (the FUSE server checks
/// them when it opens them, `fuse_verity`); also when the files all go
/// through the FUSE file system (`through_fuse`).
fn overlay_verity(spec: &Spec, through_fuse: bool, measured: bool) -> &str {
    match spec.lazy.is_none() || (!through_fuse && measured) {
        true => &spec.verity,
        false => "off",
    }
}

/// The files the store lacks, asked of the engine, the startup profile of the image
/// (recorded for its window, and read to fetch in its order), for the mounts
/// made from now on.  The peers' profile, when the image has none, is asked
/// for once the overlay is made.
fn start_lazy(
    spec: &Spec,
    lazy: &LazySpec,
    given: &Given,
    store: &Arc<velarx_storage::FileStore>,
    mounts: &ImageMounts,
) -> io::Result<Option<AskPeers>> {
    // (the staging directories of the layers, in their order: one store
    // that looks in each)
    let dirs = staged_dirs(spec, lazy);
    let (first, rest) = dirs
        .split_first()
        .ok_or_else(|| io_err("a lazy image without layers"))?;
    let files = Arc::new(
        velarx_storage::FileStore::new(first)
            .map_err(io_err)?
            .with_additional(rest.to_vec()),
    );
    let connector = given
        .connector
        .clone()
        .ok_or_else(|| io_err("a lazy image with no connection to the engine"))?;
    let loader = Arc::new(LazyLoader::new(
        lazy,
        connector,
        (store.clone(), files.clone()),
    ));
    let reach = fetching(spec, lazy);
    mounts.set_staging(files);
    mounts.set_lazy_fetcher(Arc::new(ConfinedFetch {
        loader: loader.clone(),
        reach: reach.clone(),
    }));
    // The first run of a lazy image notes the files looked up; the next
    // fetch them first.
    let pull = &lazy.pull;
    let (Some(name), Some(dir), secs) = (&lazy.profile, &given.profile_dir, pull.lazy_profile_secs)
    else {
        return Ok(None);
    };
    if secs == 0 {
        return Ok(None);
    }
    let held = Arc::new(dir.try_clone()?);
    let place = velarx_fuse::profile::Place::in_dir(held.clone(), name)?;
    let order = place.read(pull.lazy_profile_files);
    // (the thread that saves the profile is made by one that confined itself
    // to the directory of the profile: it has that confinement)
    // (named by the descriptor the profile is written through, which the
    // place holds for as long as the threads that write it live)
    let profile_dir = velarx_sys::fd::proc_path(&*held);
    let recording = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("profile".into())
            .spawn_scoped(scope, || {
                fetch_thread(&Fetching {
                    make: vec![profile_dir.clone()],
                    ..Fetching::default()
                })?;
                Ok::<_, io::Error>(velarx_fuse::profile::Recording::start(
                    place.clone(),
                    std::time::Duration::from_secs(secs),
                    pull.lazy_profile_files,
                ))
            })
            .map_err(io_err)?
            .join()
            .unwrap_or_else(|_| Err(io_err("the start of the profile panicked")))
    });
    match recording {
        Ok(recording) => mounts.set_recording(recording),
        Err(e) => tracing::info!("no startup profile of the image: {e}"),
    }
    let mut peers = reach;
    peers.make.push(profile_dir);
    Ok(
        (order.is_empty() && pull.lazy_profile_peers).then(|| AskPeers {
            loader,
            image_id: lazy.image_id.clone(),
            place,
            max: pull.lazy_profile_files,
            reach: peers,
        }),
    )
}

/// The staging directories of the layers of the image (`layers/<stem>/files`
/// below the staging directory of the store), in the order of the layers.
fn staged_dirs(spec: &Spec, lazy: &LazySpec) -> Vec<PathBuf> {
    let area = velarx_content::pull::staged::Staging::new(&lazy.staging);
    spec.layers
        .iter()
        .filter_map(|l| velarx_types::LayerKey::parse(l))
        .map(|k| area.layer_files(&k))
        .collect()
}

/// What the threads that ask for files reach (`confine::fetch_thread`):
/// they read the stores and the staging directories of the layers of the
/// image (to open and measure what the engine staged); they make no file,
/// and look up no socket (their connections come through the connector).
fn fetching(spec: &Spec, lazy: &LazySpec) -> Fetching {
    Fetching {
        read: std::iter::once(spec.store.clone())
            .chain(spec.more_stores.iter().cloned())
            .chain(staged_dirs(spec, lazy))
            .collect(),
        make: Vec::new(),
    }
}

thread_local! {
    /// This thread confined itself for fetching, or why it could not.
    static FETCH_CONFINED: std::cell::RefCell<Option<Result<(), String>>> =
        const { std::cell::RefCell::new(None) };
}

/// The fetcher of the FUSE file system of a lazy image: a thread that asks
/// for files (the `fetch` workers) confines itself when it starts, before
/// any request, for good; one that cannot asks for nothing.
struct ConfinedFetch {
    loader: Arc<LazyLoader>,
    reach: Fetching,
}

impl ConfinedFetch {
    fn confined(&self) -> Result<(), String> {
        FETCH_CONFINED.with(|c| {
            c.borrow_mut()
                .get_or_insert_with(|| {
                    fetch_thread(&self.reach)
                        .map_err(|e| format!("the fetching thread cannot be confined: {e}"))
                })
                .clone()
        })
    }
}

impl velarx_fuse::LazyFileFetcher for ConfinedFetch {
    fn thread_started(&self) -> Result<(), String> {
        self.confined()
    }

    fn fetch_files_blocking(
        &self,
        layer_digest: &str,
        file_digests: &[String],
        timeout: Option<std::time::Duration>,
    ) -> Vec<Result<std::fs::File, String>> {
        match self.confined() {
            Ok(()) => self
                .loader
                .fetch_files_blocking(layer_digest, file_digests, timeout),
            Err(e) => file_digests.iter().map(|_| Err(e.clone())).collect(),
        }
    }

    fn batch_limit(&self) -> usize {
        self.loader.batch_limit()
    }
}

/// How long the profile of the peers is waited for: meanwhile the
/// container runs, its lookups are fetched as they come.
const PEER_PROFILE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The question for the startup profile of an image to the engine (which
/// asks the fetchers of the peers), asked in the background of the
/// container, and kept when the store has none: the completer of the pull
/// fetches in its order.
struct AskPeers {
    loader: Arc<LazyLoader>,
    image_id: String,
    place: velarx_fuse::profile::Place,
    max: usize,
    /// What the thread reaches: what a fetch does, and the directory of the
    /// profile.
    reach: Fetching,
}

impl AskPeers {
    fn start(self) {
        let spawned = std::thread::Builder::new()
            .name("peer-profile".into())
            .spawn(move || {
                let Self {
                    loader,
                    image_id,
                    place,
                    max,
                    reach,
                } = self;
                if let Err(e) = fetch_thread(&reach) {
                    tracing::info!("no profile of the peers: the thread cannot be confined: {e}");
                    return;
                }
                let shared = loader.peer_profile(max, PEER_PROFILE_WAIT);
                if shared.is_empty() {
                    return;
                }
                tracing::debug!(
                    "Image {image_id}: a startup profile of {} files from the peers",
                    shared.len()
                );
                let text = serde_json::json!({"v": 1, "files": shared}).to_string();
                if let Err(e) = place.keep_if_absent(text.as_bytes()) {
                    tracing::debug!("cannot keep the startup profile of {image_id}: {e}");
                }
            });
        if let Err(e) = spawned {
            tracing::info!("no profile of the peers: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn spec(layers: usize) -> Spec {
        Spec {
            layers: (0..layers).map(|n| format!("sha256:{n:064x}")).collect(),
            owners: (vec![0, 1000], vec![0]),
            store: "/s/objects".into(),
            more_stores: vec!["/ro/objects".into()],
            translate: IdTranslate::default(),
            userxattr: true,
            verity: "on".into(),
            enforce: false,
            lowest_stubs: false,
            lazy: None,
        }
    }

    fn null() -> OwnedFd {
        OwnedFd::from(File::open("/dev/null").unwrap())
    }

    /// The checks of the FUSE file system on the files it opens: every file
    /// where it must (`require`, or the digests enforced), the store's where
    /// the engine says `on`, none otherwise.
    #[test]
    fn the_fuse_file_system_checks_what_the_overlay_says() {
        for (verity, require, want) in [
            ("on", false, VerityMode::On),
            ("off", false, VerityMode::Off),
            ("require", false, VerityMode::Require),
            ("off", true, VerityMode::Require),
            ("on", true, VerityMode::Require),
        ] {
            assert_eq!(fuse_verity(verity, require), want, "{verity} {require}");
        }
    }

    /// A job for an image that is being pulled.
    fn lazy_spec(verity: &str, require: bool) -> Spec {
        let mut r = spec(2);
        r.verity = verity.into();
        r.lazy = Some(LazySpec {
            image_id: "a".repeat(64),
            staging: "/s/staging".into(),
            pull: velarx_config::Config::default().pull,
            fsverity: (true, require),
            proxy: "/run/services/image-fetch/engine".into(),
            tokens: HashMap::from([("sha256:l".to_string(), "t".to_string())]),
            profile: Some("abc.profile.json".into()),
        });
        r
    }

    fn dir_fd(path: &Path) -> OwnedFd {
        OwnedFd::from(File::open(path).unwrap())
    }

    /// The overlay checks the files of the data-only layers where they all
    /// have fs-verity: those of the store, and with those of a staging on its
    /// file system; not those of the FUSE file system, nor of a staging on
    /// another file system, nor when the files all go through the FUSE file
    /// system.  A complete image is the engine's word whatever else.
    #[test]
    fn what_the_overlay_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let (objects, staging) = (tmp.path().join("objects"), tmp.path().join("staging"));
        std::fs::create_dir_all(&objects).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        // (proc is a file system of its own)
        let elsewhere = Path::new("/proc/self");
        for verity in ["off", "on", "require"] {
            let complete = Spec {
                verity: verity.into(),
                ..spec(2)
            };
            for (through_fuse, measured) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                assert_eq!(overlay_verity(&complete, through_fuse, measured), verity);
            }
            let same = [dir_fd(&objects), dir_fd(&staging)];
            let other = [dir_fd(&objects), dir_fd(elsewhere)];
            let lazy = lazy_spec(verity, false);
            let on_same_device = measured(&lazy, &same);
            assert_eq!(
                on_same_device,
                verity != "off",
                "staging on the store's file system"
            );
            assert!(!measured(&lazy, &other), "staging elsewhere");
            assert!(!measured(&lazy, &[]), "no directory");
            assert_eq!(
                overlay_verity(&lazy, false, on_same_device),
                verity,
                "staging"
            );
            assert_eq!(
                overlay_verity(&lazy, false, false),
                "off",
                "elsewhere or FUSE"
            );
            assert_eq!(overlay_verity(&lazy, true, true), "off", "through FUSE");
        }
    }

    /// With `fsverity_require` the files of a lazy image all go through the
    /// FUSE file system, which checks them, where the overlay cannot check
    /// them all (a staging on another file system than the store), and where
    /// the overlay follows the stubs of the lowest layer only; a complete
    /// image or no requirement never.
    #[test]
    fn what_goes_through_fuse() {
        for (require, stubs, measured, lazy, want) in [
            (true, Stubs::Lowest, true, true, true),
            (true, Stubs::Lowest, false, true, true),
            (true, Stubs::Every, true, true, false),
            (true, Stubs::Every, false, true, true),
            (false, Stubs::Lowest, false, true, false),
            (false, Stubs::Every, false, true, false),
            (true, Stubs::Lowest, false, false, false),
            (true, Stubs::Every, false, false, false),
        ] {
            let mut r = lazy_spec("require", require);
            if !lazy {
                r.lazy = None;
            }
            assert_eq!(
                data_through_fuse(&r, stubs, measured),
                want,
                "{require} {stubs:?} {measured} {lazy}"
            );
        }
    }

    /// The descriptors of a lazy image are `/dev/fuse`, the layers, the
    /// indexes and the profile's directory, and they come apart as they were
    /// put together.
    #[test]
    fn the_descriptors_of_a_lazy_image_come_apart() {
        for (layers, profile) in [(1, true), (3, false), (2, true)] {
            let mut r = lazy_spec("on", false);
            r.layers = (0..layers).map(|n| format!("sha256:{n:064x}")).collect();
            let lazy = r.lazy.as_mut().unwrap();
            lazy.profile = profile.then(|| "p.json".to_string());
            assert_eq!(r.descriptors(), 2 * layers + usize::from(profile));
            let fds: Vec<OwnedFd> = (0..1 + r.descriptors()).map(|_| null()).collect();
            let given = split(&r, fds).unwrap();
            assert_eq!(given.images.len(), layers);
            assert_eq!(given.indexes.len(), layers);
            assert_eq!(given.profile_dir.is_some(), profile);
        }
        // an image that is not lazy has the layers only
        let r = spec(2);
        assert_eq!(r.descriptors(), 2);
        let given = split(&r, (0..3).map(|_| null()).collect()).unwrap();
        assert_eq!(given.images.len(), 2);
        assert!(given.indexes.is_empty() && given.profile_dir.is_none());
        // one descriptor short, or one more, is refused with the count
        let e = split(&r, (0..2).map(|_| null()).collect())
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("2 descriptors for 2 layers"), "{e}");
    }
}
