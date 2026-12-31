// SPDX-License-Identifier: Apache-2.0
//! The engine's side of a pull that a fetcher brings in: the
//! scope of the pull (`Open`), one staging directory per layer
//! (`staging/layers/<stem>`, held by the lease `staging/meta/<stem>/lease`),
//! the table of contents of a layer by `Probe` and the files the store lacks
//! by `Layer` and `Fetch`.  Each file a fetcher says it staged is opened
//! beneath the layer's staging directory and given to the pull's session,
//! which the replay of the tar-split then checks against the diff id as it
//! checks every file of the layer: nothing a fetcher wrote is believed.
//! A lazy pull's files stay in the staging of their layer
//! (`StagedFetch::stage_files`), where its containers find them and its
//! commit links them; the staging of a layer a lazy pull staged
//! (`meta/<stem>/layer.json`) is never removed by an eager pull or the sweep.

use super::staged::LayerLease;
use crate::fetcher::fetch::{Blob, URLS};
use crate::fetcher::fetch_client::{CallError, FetchConn, Scoping};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::debug;
use velarx_base::sync::Locked;
use velarx_types::digest::Digest;
use velarx_types::ImageResult;

pub use crate::pull::staged::{LAYERS, META};

mod batch;
mod fetcher;
mod probe;
mod reuse;
mod staged_file;
mod staging;
mod tell;
mod whole;
pub use batch::{Committed, Walked};
pub use fetcher::Link;
pub(crate) use fetcher::CONNECTED;
#[cfg(test)]
pub(crate) use fetcher::TEST_IDLE;
use fetcher::{fetcher_error, Fetcher, Pending};
pub use probe::Table;
pub use reuse::Reuses;
pub use staging::{sweep, LayerStaging};
pub use whole::Whole;

/// The fetchers of a pull before the registry fetcher, the registry fetcher
/// with how long it may be silent in a call (none: `registry` is not one of
/// the sources), and those after it.
type Sources = (
    Vec<Link>,
    Option<(FetchConn, std::time::Duration)>,
    Vec<Link>,
);

/// The device and inode of a staging directory.
type StagingId = (u64, u64);

/// The blob of `layer` as the fetchers are told of it.
fn blob_of(layer: &velarx_types::OciDescriptor) -> Blob {
    Blob {
        digest: layer.digest.to_string(),
        size: u64::try_from(layer.size).unwrap_or(0),
        media_type: layer.media_type.clone(),
        annotations: (!layer.annotations.is_empty()).then(|| {
            layer
                .annotations
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }),
    }
}

/// A pull through the engine's ordered list of fetchers: the scope each
/// was given (each its own; the credentials only to the registry
/// fetcher), and the layers the engine told them of.  The engine walks the
/// list for every request: a fetcher answers only for itself, and what it
/// does not have (`unavailable`) or could not bring (`failed`) is asked of
/// the next; a request it refuses ends the walk.
pub struct StagedFetch {
    /// The store has fs-verity: every fetcher seals what it stages, so a
    /// file the kernel does not measure is not what it says
    verity: bool,
    /// The user of the engine: the owner of every file a fetcher stages
    /// (asked once for the pull, not for each file)
    euid: u32,
    /// The fetcher that staged each file of a lazy layer, by the digest of
    /// the layer's blob and the key: what the failure of the completion names
    placed: Mutex<HashMap<(String, String), String>>,
    /// In the order of `[pull] sources`
    fetchers: Vec<Fetcher>,
    /// The place of the origin (the registry fetcher) in `fetchers`: none
    /// when `registry` is not one of the sources
    origin: Option<usize>,
    /// `<store>/staging`
    root: PathBuf,
    /// The layers of the manifest of the image, in order, as the engine
    /// hashed it
    blobs: Vec<Blob>,
    /// The digests of the layers of the manifest, in order
    layers: Vec<Digest>,
    /// The most objects of a `Fetch` that every fetcher takes
    max_objects: usize,
    /// The layers each fetcher was told of (the place in `fetchers`), by
    /// the blob, with the staging directory it was given (device and
    /// inode): a staging made again since (the layer was committed and
    /// removed, and is fetched anew) is told again, or the fetchers would
    /// write into the removed one
    told: Mutex<HashMap<String, Vec<Option<StagingId>>>>,
    /// The layers the fetchers were asked about (`Probe`) since they were
    /// last forgotten: what a fetcher keeps for a blob it read to answer
    /// goes with `Forget`, told or not
    probed: Mutex<std::collections::HashSet<String>>,
    /// Held while a layer is told, one for each layer by its blob: a second
    /// walk of the layer, at the same time, waits for the `Layer` call of
    /// the first, not for nothing; other layers are told meanwhile
    telling: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The fetchers but the origin whose `Layer` failed (the place in
    /// `fetchers`): not asked again by this pull, so that no call waits for
    /// one that is silent
    unwilling: Vec<std::sync::atomic::AtomicBool>,
    /// The staging of each layer that is open, by its name: a layer that is
    /// opened twice while it is open is one staging (whoever drops the
    /// last takes it away)
    open: Arc<Mutex<HashMap<String, std::sync::Weak<LayerStaging>>>>,
    /// The lease of each layer the pull holds, by the stem of its staging
    /// ([`StagedFetch::leased`]): an open staging keeps it, this map does
    /// not (the pull holds it)
    leases: Mutex<HashMap<String, std::sync::Weak<LayerLease>>>,
}

impl StagedFetch {
    /// The scope of the fetchers of `links`, in order, with nothing but the
    /// verity of the store: one that is not there or refuses it is left out.
    async fn open_links(links: Vec<Link>, verity: bool) -> Vec<Fetcher> {
        let mut fetchers = Vec::new();
        for Link {
            name,
            mut conn,
            idle,
        } in links
        {
            let opened = async {
                let info = conn.get_info().await?;
                conn.open(Scoping {
                    verity,
                    source: None,
                    tls_verify: None,
                    mirrors: true,
                    target: None,
                    access: None,
                    idle,
                })
                .await?;
                Ok::<_, CallError>(info)
            };
            match crate::idle::within(idle, opened).await {
                Ok(info) => fetchers.push(Fetcher {
                    name,
                    control: tokio::sync::Mutex::new(conn),
                    idle,
                    max_objects: info.limit("max_objects").unwrap_or(1).max(1) as usize,
                    reuse: info.can("reuse"),
                    handover: info.can("handover"),
                    table: info.can("table"),
                    lost: Default::default(),
                    pending: Mutex::default(),
                }),
                Err(e) => debug!("The fetcher {name} is left out of the pull: {e}"),
            }
        }
        fetchers
    }

    /// Open the scope of a pull of `manifest` on each fetcher, in order:
    /// on those of `before` and `after` with nothing but the verity of the
    /// store, on the registry fetcher `end` between them (none: `registry`
    /// is not one of the sources) with the repository and the credentials
    /// `access` (the JSON of a `RegistryAccess`; the scope is opened by the
    /// first call that reaches the registry fetcher).
    /// A fetcher of `before` or `after` that is not there or refuses the
    /// scope is left out.
    pub async fn open(
        (before, end, after): Sources,
        root: &Path,
        verity: bool,
        (repository, tls_verify): (&str, bool),
        access: Option<&[u8]>,
        manifest: &[u8],
    ) -> ImageResult<Arc<Self>> {
        let mut fetchers = Self::open_links(before, verity).await;
        let mut origin = None;
        if let Some((mut end, idle)) = end {
            let info = end
                .get_info()
                .await
                .map_err(|e| fetcher_error("registry", e))?;
            origin = Some(fetchers.len());
            fetchers.push(Fetcher {
                name: "registry".into(),
                control: tokio::sync::Mutex::new(end),
                idle,
                max_objects: info.limit("max_objects").unwrap_or(1).max(1) as usize,
                reuse: info.can("reuse"),
                handover: info.can("handover"),
                table: info.can("table"),
                lost: Default::default(),
                pending: Mutex::new(Some(Pending {
                    verity,
                    repository: repository.to_string(),
                    tls_verify,
                    access: access.map(|a| a.to_vec().into()),
                })),
            });
        }
        fetchers.extend(Self::open_links(after, verity).await);
        Self::assemble(fetchers, origin, root, verity, manifest)
    }

    /// [`StagedFetch::open`] for a pull whose origin is a path: `end` is a
    /// connection of the origin process that has its scope already
    /// (`Connect`) and how long it may be silent in a call, the name of its
    /// fetcher is `name`.
    pub async fn open_scoped(
        before: Vec<Link>,
        (mut end, idle): (FetchConn, std::time::Duration),
        name: &str,
        root: &Path,
        verity: bool,
        manifest: &[u8],
    ) -> ImageResult<Arc<Self>> {
        let mut fetchers = Self::open_links(before, verity).await;
        let info = end.get_info().await.map_err(|e| fetcher_error(name, e))?;
        let origin = Some(fetchers.len());
        fetchers.push(Fetcher {
            name: name.into(),
            control: tokio::sync::Mutex::new(end),
            idle,
            max_objects: info.limit("max_objects").unwrap_or(1).max(1) as usize,
            reuse: info.can("reuse"),
            handover: info.can("handover"),
            table: info.can("table"),
            lost: Default::default(),
            pending: Mutex::default(),
        });
        Self::assemble(fetchers, origin, root, verity, manifest)
    }

    /// The pull of `manifest` over the fetchers once they are open.
    fn assemble(
        fetchers: Vec<Fetcher>,
        origin: Option<usize>,
        root: &Path,
        verity: bool,
        manifest: &[u8],
    ) -> ImageResult<Arc<Self>> {
        let max_objects = fetchers.iter().map(|f| f.max_objects).min().unwrap_or(1);
        let unwilling = fetchers.iter().map(|_| Default::default()).collect();
        let parsed: velarx_types::OciManifest = serde_json::from_slice(manifest)?;
        let mut blobs: Vec<Blob> = parsed.layers.iter().map(blob_of).collect();
        // (the `urls` of the layers, which a descriptor does not keep)
        for (i, urls) in velarx_types::oci::layer_urls(manifest)? {
            let annotations = blobs[i].annotations.get_or_insert_default();
            annotations.insert(URLS.to_string(), urls);
        }
        Ok(Arc::new(Self {
            verity,
            euid: rustix::process::geteuid().as_raw(),
            placed: Mutex::default(),
            fetchers,
            origin,
            root: root.to_path_buf(),
            blobs,
            layers: parsed.layers.iter().map(|l| l.digest).collect(),
            max_objects,
            told: Mutex::default(),
            probed: Mutex::default(),
            telling: Mutex::default(),
            unwilling,
            open: Arc::default(),
            leases: Mutex::default(),
        }))
    }

    /// The pull holds `leases` until it is over: the staging of each of
    /// these layers keeps its lease until it is removed, whatever thread
    /// drops it last.
    pub fn leased(&self, leases: &[Arc<LayerLease>]) {
        self.leases.locked().extend(
            leases
                .iter()
                .map(|l| (l.key().file_stem(), Arc::downgrade(l))),
        );
    }

    /// Whether the fetcher at `at` is left out of the pull: a `Layer` of it
    /// failed.
    fn unwilling(&self, at: usize) -> bool {
        self.unwilling[at].load(std::sync::atomic::Ordering::Relaxed)
    }

    /// A connection of a fetcher failed: its scope is gone with it (a peer
    /// that restarted), and this pull is to be opened again.
    pub fn stale(&self) -> bool {
        self.fetchers
            .iter()
            .any(|f| f.lost.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// The names of the fetchers of the pull, in the order they are asked.
    pub fn sources(&self) -> Vec<&str> {
        self.fetchers.iter().map(|f| f.name.as_str()).collect()
    }

    /// The name of the last fetcher of the pull: the party of what no
    /// fetcher had.
    fn last_name(&self) -> &str {
        self.fetchers.last().map_or("registry", |f| f.name.as_str())
    }

    /// The fetcher that staged the file `key` of the lazy layer whose blob is
    /// `layer`, when this process's walk did.
    pub fn staged_by(&self, layer: &str, key: &str) -> Option<String> {
        self.placed
            .locked()
            .get(&(layer.to_string(), key.to_string()))
            .cloned()
    }
}

#[cfg(test)]
mod tests;
