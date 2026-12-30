// SPDX-License-Identifier: Apache-2.0
//! The staging directory of a layer, and the sweep of those no process stages any more.

use super::{StagedFetch, LAYERS, META};
use crate::pull::staged::LayerLease;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::debug;
use velarx_base::sync::Locked;
use velarx_types::{ImageError, ImageResult, OciDescriptor};

/// Whether the layer of `stem` is staged by a lazy pull (`meta/<stem>/layer.json`):
/// its staging is the lazy pull's, kept when a fetch into it ends.
pub(super) fn lazily_staged(root: &Path, stem: &str) -> bool {
    root.join(META).join(stem).join("layer.json").is_file()
}

/// The staging of a layer, removed when it is dropped, before its lease is
/// let go.
/// The staging of a layer of an eager pull, open
/// ([`StagedFetch::open_layer`]).  Whatever the end of the fetches, also a
/// cancel, what is staged goes with it (it is the session's, or of a pull
/// that failed), unless a lazy pull keeps the layer; a process that dies
/// leaves it to the collector, [`sweep`].
pub struct LayerStaging {
    root: PathBuf,
    stem: String,
    /// A lazy pull staged the layer: its staging stays
    keep: bool,
    pub(super) dir: File,
    /// The fetcher that staged each file, by key
    placed: Mutex<HashMap<String, String>>,
    /// The lease of the layer, when the pull holds it: let go after the
    /// staging is removed (a field is dropped after the `Drop` of its
    /// struct)
    _lease: Option<Arc<LayerLease>>,
}

impl LayerStaging {
    /// The staging of the layer `stem` below `root`, made now.
    #[cfg(test)]
    pub(crate) fn made_for_test(root: &Path, stem: &str) -> Arc<Self> {
        let path = root.join(LAYERS).join(stem);
        std::fs::create_dir_all(&path).unwrap();
        Arc::new(Self {
            root: root.to_path_buf(),
            stem: stem.to_string(),
            keep: false,
            dir: File::open(&path).unwrap(),
            placed: Mutex::default(),
            _lease: None,
        })
    }

    /// The fetcher `name` staged the file `key`.
    pub fn placed_by(&self, key: &str, name: &str) {
        self.placed
            .locked()
            .insert(key.to_string(), name.to_string());
    }

    /// The fetcher that staged the file `key` (the commit's failure names it).
    pub fn staged_by(&self, key: &str) -> Option<String> {
        self.placed.locked().get(key).cloned()
    }

    /// The path of the staging directory of the layer.
    pub fn path(&self) -> PathBuf {
        self.root.join(LAYERS).join(&self.stem)
    }

    /// A lazy pull staged the layer: its staging stays whoever is done with
    /// it, and the files in it are where its containers find them.
    pub fn kept(&self) -> bool {
        self.keep
    }

    /// The directory of the staged files of the layer (the one the commit
    /// names the files of by `ab/cdef...`).
    pub fn files(&self) -> PathBuf {
        self.path().join("files")
    }

    /// The staging directory of the layer.
    pub fn dir(&self) -> &File {
        &self.dir
    }
}

impl Drop for LayerStaging {
    fn drop(&mut self) {
        // (a lazy pull of another process may have adopted the layer since
        // it was opened)
        if self.keep || lazily_staged(&self.root, &self.stem) {
            return;
        }
        let path = self.root.join(LAYERS).join(&self.stem);
        // (the files side by side; what that leaves, and its error, is the
        // removal's below)
        let _ = self
            .dir
            .try_clone()
            .and_then(|d| velarx_base::tree::empty_side_by_side(d.into(), "".as_ref()));
        if let Err(e) = velarx_base::tree::remove_dir_all(&path) {
            if e.kind() != io::ErrorKind::NotFound {
                debug!("The staging {}: {e}", path.display());
            }
        }
    }
}

/// Remove the staging of the layers that no process stages any more (their
/// lease is not held: the process died), no lazy pull keeps and no live
/// pull pins (a lazy pull stages the files the image of a layer holds
/// before it publishes the layer); the number removed.
pub fn sweep(root: &Path) -> io::Result<usize> {
    let mut removed = 0;
    let pinned: std::collections::BTreeSet<String> = crate::pull::holds::pinned(root)?
        .layers
        .iter()
        .filter_map(|k| velarx_types::LayerKey::parse(k))
        .map(|k| k.file_stem())
        .collect();
    let stems: std::collections::BTreeSet<std::ffi::OsString> = [LAYERS, META]
        .iter()
        .filter_map(|d| std::fs::read_dir(root.join(d)).ok())
        .flat_map(|d| d.flatten().map(|e| e.file_name()))
        .collect();
    for stem in stems {
        // (the lease is taken as every remover takes it: a lease file that
        // is not there yet is the one of a puller that is about to make it)
        let lease = crate::pull::staged::Staging::new(root)
            .lease_stem_if(&stem.to_string_lossy(), false)?;
        let name = stem.to_string_lossy();
        let (leased, lazily, pins) = (
            lease.is_some(),
            lazily_staged(root, &name),
            pinned.contains(name.as_ref()),
        );
        velarx_lock_core::traced!(saw_lease(|s| {
            s.same_inode = Some(leased);
            s.lazily_staged = Some(lazily);
            s.pinned = Some(pins);
        }));
        if !velarx_lock_core::lease::sweep_may_remove(leased, lazily, pins) {
            // (what a fetcher that died left in a staging that stays)
            velarx_sys::unnamed::sweep(&root.join(LAYERS).join(&stem).join("incoming"))?;
            continue;
        }
        crate::pull::staged::Staging::new(root).remove_stem(&name)?;
        velarx_lock_core::traced!(did_lease(velarx_lock_core::lease::Op::RemoveStaging));
        removed += 1;
    }
    Ok(removed)
}

impl StagedFetch {
    /// The staging of `layer`, open, for an eager pull: the engine holds
    /// the lease of the layer (`meta/<stem>/lease`, taken with the lock of
    /// the layer before it planned what the store lacks, and let go once
    /// the layer is recorded and its staging is gone), so that another engine that pulls the layer
    /// waits for it and finds the layer in the store.  The staging goes
    /// with the result, unless a lazy pull keeps the layer.
    pub async fn open_layer(&self, layer: &OciDescriptor) -> ImageResult<Arc<LayerStaging>> {
        self.open_layer_as(velarx_types::LayerKey::expected(layer))
            .await
    }

    /// [`StagedFetch::open_layer`] for the layer `key`: a layer
    /// with no table of contents is the layer of its blob, whose staging is
    /// not the one of a table (two blobs may have one table).
    pub async fn open_layer_as(
        &self,
        key: velarx_types::LayerKey,
    ) -> ImageResult<Arc<LayerStaging>> {
        let stem = key.file_stem();
        let root = self.root.clone();
        let open = self.open.clone();
        let lease = self
            .leases
            .locked()
            .get(&stem)
            .and_then(std::sync::Weak::upgrade);
        tokio::task::spawn_blocking(move || {
            // (looked up and made under one lock: a staging that is made
            // twice would be removed by the drop of the second)
            let mut open = open.locked();
            open.retain(|_, w| w.strong_count() > 0);
            if let Some(there) = open.get(&stem).and_then(std::sync::Weak::upgrade) {
                return Ok(there);
            }
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            let path = root.join(LAYERS).join(&stem);
            builder.create(&path)?;
            let dir = File::open(&path)?;
            let keep = lazily_staged(&root, &stem);
            let made = Arc::new(LayerStaging {
                root,
                stem: stem.clone(),
                keep,
                dir,
                placed: Mutex::default(),
                _lease: lease,
            });
            open.insert(stem, Arc::downgrade(&made));
            Ok::<_, ImageError>(made)
        })
        .await
        .map_err(|e| ImageError::Layer(format!("the staging of a layer: {e}")))?
    }
}
