// SPDX-License-Identifier: Apache-2.0
//! Telling the fetchers of a layer and of its staging directory.

use super::fetcher::{fault, Breaker};
use super::{StagedFetch, LAYERS};
use crate::fetcher::fetch::Blob;
use crate::fetcher::fetch_client::CallError;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use tracing::debug;
use velarx_base::sync::Locked;
use velarx_fetchwalk_core as fw;
use velarx_types::{ImageError, ImageResult, OciDescriptor};

impl StagedFetch {
    /// Tell the fetchers of the lazily staged `layer` (its table `toc_z` as
    /// the layer has it) and of the staging directory of the layer of
    /// `stem`, made if it is not there, ahead of its first fetch, which
    /// then does not wait for it.
    pub async fn tell_layer(
        &self,
        stem: &str,
        layer: &OciDescriptor,
        toc_z: &[u8],
    ) -> ImageResult<()> {
        let dir = self.lazy_staging(stem).await?;
        let breaker = Breaker::new(self.fetchers.len());
        self.tell(layer, (&dir, Some(toc_z)), &breaker, true).await
    }

    /// The staging directory of the layer of `stem` of a lazy pull, open
    /// (made if it is not there).
    pub(super) async fn lazy_staging(&self, stem: &str) -> ImageResult<File> {
        let dir = self.root.join(LAYERS).join(stem);
        let opened = dir.clone();
        tokio::task::spawn_blocking(move || {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(&opened)?;
            File::open(&opened)
        })
        .await
        .map_err(|e| ImageError::Layer(format!("the staging of a layer: {e}")))?
        .map_err(|e| ImageError::Layer(format!("the staging {}: {e}", dir.display())))
    }

    /// The staging of the layer whose blob is `layer` went (committed,
    /// removed): its fetchers forget it (`Cancel`), and it is told again
    /// when it is fetched anew.  What a fetcher answers is of no matter.
    pub async fn forget(&self, layer: &str) {
        self.placed.locked().retain(|(l, _), _| l != layer);
        self.telling.locked().remove(layer);
        let told = self.told.locked().remove(layer).is_some();
        let probed = self.probed.locked().remove(layer);
        if !told && !probed {
            return;
        }
        for (at, fetcher) in self.fetchers.iter().enumerate() {
            if self.unwilling(at) {
                continue;
            }
            let mut control = fetcher.control.lock().await;
            // (a scope that is not open was told of nothing)
            if fetcher.pending().is_some() {
                continue;
            }
            if let Err(e) = crate::idle::within(fetcher.idle, control.forget(layer)).await {
                debug!("The fetcher {} keeps the layer {layer}: {e}", fetcher.name);
            }
        }
    }

    /// A fetcher refused a request for `layer`: that it was not told of it
    /// is the engine's state, not the request's fault.  It is not asked
    /// again by this call and told again by the next, and the walk goes on.
    pub(super) fn untell(&self, layer: &str, at: usize, e: &CallError) {
        if !fw::tripped(fault(e)).untells {
            return;
        }
        if let Some(slot) = self
            .told
            .locked()
            .get_mut(layer)
            .and_then(|known| known.get_mut(at))
        {
            *slot = None;
        }
    }

    /// Tell the fetchers of `layer` (whose verified table of contents, as
    /// the layer has it, is `toc_z`, if it has one) and its staging
    /// directory `dir`, once; the origin only `with_origin`.
    pub(super) async fn tell(
        &self,
        layer: &OciDescriptor,
        (dir, toc_z): (&File, Option<&[u8]>),
        breaker: &Breaker,
        with_origin: bool,
    ) -> ImageResult<()> {
        let name = layer.digest.to_string();
        let telling = (self.telling.locked())
            .entry(name.clone())
            .or_default()
            .clone();
        let _telling = telling.lock().await;
        for (i, fetcher) in self.fetchers.iter().enumerate() {
            if self.unwilling(i) {
                breaker.distrust(i, fetcher, "a layer it was told of failed");
            }
        }
        let staging = dir.metadata().map(|m| (m.dev(), m.ino()))?;
        let missed: Vec<bool> = {
            let told = self.told.locked();
            let known = told.get(&name);
            (0..self.fetchers.len())
                .map(|i| known.and_then(|k| k.get(i).copied().flatten()) != Some(staging))
                .collect()
        };
        if missed.iter().any(|m| *m) {
            let toc_fd = toc_z
                .map(velarx_base::sealed::sealed_memory)
                .transpose()
                .map_err(ImageError::Io)?;
            let described = Blob {
                digest: name.clone(),
                size: u64::try_from(layer.size).unwrap_or(0),
                media_type: layer.media_type.clone(),
                annotations: (!layer.annotations.is_empty()).then(|| {
                    layer
                        .annotations
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                }),
            };
            // (every fetcher is told, by the engine)
            for (i, fetcher) in self.fetchers.iter().enumerate() {
                let asked = fw::asks(breaker.usable(i), with_origin, Some(i) == self.origin);
                if !fw::tells(missed[i], asked, described.has_table(), fetcher.table) {
                    continue;
                }
                let toc = toc_fd
                    .as_ref()
                    .map(OwnedFd::try_clone)
                    .transpose()
                    .map_err(ImageError::Io)?;
                let said = async {
                    let mut control = fetcher.control().await?;
                    crate::idle::within(fetcher.idle, control.layer(&name, &described, dir, toc))
                        .await
                }
                .await;
                match said {
                    Ok(()) => {
                        let mut told = self.told.locked();
                        let known = told.entry(name.clone()).or_default();
                        known.resize(self.fetchers.len(), None);
                        known[i] = Some(staging);
                    }
                    // (one that cannot take the layer, whatever it says, is
                    // not asked for it by this walk, and by no call of the
                    // pull unless it is the origin)
                    Err(e) => {
                        if Some(i) != self.origin {
                            self.unwilling[i].store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                        breaker.distrust(i, fetcher, &e.to_string());
                    }
                }
            }
        }
        Ok(())
    }
}
