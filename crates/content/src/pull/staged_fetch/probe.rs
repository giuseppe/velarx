// SPDX-License-Identifier: Apache-2.0
//! The `Probe` of the layers: their tables of contents, asked of the list in order.

use super::batch::Walked;
use super::fetcher::{fetcher_error, refused, Breaker, Fetcher};
use super::StagedFetch;
use crate::fetcher::fetch::{Blob, Parts, Probed, TocSource};
use crate::fetcher::fetch_client::CallError;
use std::fs::File;
use velarx_base::sync::Locked;
use velarx_fetchwalk_core as fw;
use velarx_proto::transfer::FailureClass;
use velarx_types::digest::Digest;
use velarx_types::{ImageError, ImageResult, OciDescriptor};

/// The table of contents and tar-split of a layer as a fetcher gave them
/// (compressed, not verified), and who gave them: `by` the name of the
/// fetcher, none for the origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub toc_z: Vec<u8>,
    pub ts_z: Vec<u8>,
    pub by: Option<String>,
}

/// What a probe found for each layer asked: its reply, and the table it
/// carried (none: it carried none).
type Found = Vec<(Probed, Option<Table>)>;

/// The replies of one fetcher to a probe, each with the compressed table
/// of contents and tar-split it carried, read.
type Replies = Vec<(Probed, Option<(Vec<u8>, Vec<u8>)>)>;

impl Table {
    /// The bytes of the table and tar-split, counted under who gave them.
    pub fn walked(&self) -> Walked {
        Walked::of(
            self.by.as_deref(),
            (self.toc_z.len() + self.ts_z.len()) as u64,
        )
    }
}

impl StagedFetch {
    /// The compressed table of contents and tar-split of `layer` as the
    /// fetchers found them (for the caller to verify against the descriptor),
    /// or none when it has no table of contents for it; of a layer with a
    /// table, the `parts` asked for (empty: one that was not, or that the
    /// layer has not).  `again`: the index the last probe carried for it was
    /// wrong.
    pub async fn probe(
        &self,
        layer: &OciDescriptor,
        again: bool,
        parts: Parts,
    ) -> ImageResult<Option<Table>> {
        let Some(at) = self.layers.iter().position(|d| *d == layer.digest) else {
            return Err(ImageError::Layer(format!(
                "{} is not a layer of the image",
                layer.digest
            )));
        };
        let at = at as u32;
        let mut found = None;
        for (reply, metadata) in self.probe_all(&[at], again, parts).await? {
            if reply.layer == at {
                found = metadata;
            }
        }
        Ok(found)
    }

    /// What the fetchers can do for the layers at `at` of the manifest: the
    /// list walked with one `Probe` for each fetcher, a layer asked of the
    /// next while none brought its table of contents or can unpack it; a
    /// reply for each layer, once, with the table of contents and the
    /// tar-split it carries.  A layer nobody answered is `none`,
    /// `unreachable`.  `again`, `parts`: [`StagedFetch::probe`].
    pub async fn probe_all(&self, at: &[u32], again: bool, parts: Parts) -> ImageResult<Found> {
        self.probed.locked().extend(
            at.iter()
                .filter_map(|i| self.layers.get(*i as usize))
                .map(Digest::to_string),
        );
        let mut found: Found = Vec::new();
        // (the layer of each place of `found`)
        let mut heard: Vec<u32> = Vec::new();
        let has_table: Vec<bool> = self.blobs.iter().map(Blob::has_table).collect();
        let mut left: Vec<u32> = at.to_vec();
        // (the layers the origin said it has no table of contents for)
        let mut told_by_origin: Vec<u32> = Vec::new();
        let breaker = Breaker::new(self.fetchers.len());
        for (fetcher_at, fetcher) in self.fetchers.iter().enumerate() {
            if !breaker.usable(fetcher_at) || self.unwilling(fetcher_at) {
                continue;
            }
            if left.is_empty() {
                break;
            }
            // (a layer with a binary table only of one that reads it)
            let asked = fw::asked(&left, &has_table, fetcher.table);
            if asked.is_empty() {
                continue;
            }
            let answered = match self.probe_one(fetcher, &asked, (again, parts)).await {
                Ok(a) => a,
                Err(e) if refused(&e) => return Err(fetcher_error(&fetcher.name, e)),
                Err(e) => {
                    breaker.trip(fetcher_at, fetcher, &e);
                    continue;
                }
            };
            // (what it sent that cannot be read: it is not asked again)
            let answered = match answered {
                Ok(a) => a,
                Err(e) => {
                    breaker.distrust(fetcher_at, fetcher, &e.to_string());
                    continue;
                }
            };
            for (reply, metadata) in answered {
                // (the last word on a layer is the best one heard: a
                // fetcher that cannot reach it leaves it to the next; the
                // reason the origin gives, who knows the blob, stays)
                let is_origin = self.origin == Some(fetcher_at);
                let entry = match fw::merge(
                    reply.toc != TocSource::None,
                    told_by_origin.contains(&reply.layer),
                    is_origin,
                ) {
                    fw::Merge::Ignore => continue,
                    fw::Merge::Reason { origin } => {
                        if origin {
                            told_by_origin.push(reply.layer);
                        }
                        (reply, None)
                    }
                    fw::Merge::Table => {
                        left = fw::without(&left, reply.layer);
                        let by = (!is_origin).then(|| fetcher.name.clone());
                        let table = metadata.map(|(toc_z, ts_z)| Table { toc_z, ts_z, by });
                        (reply, table)
                    }
                };
                match fw::put(&mut heard, entry.0.layer) {
                    Some(place) => found[place] = entry,
                    None => found.push(entry),
                }
            }
        }
        for layer in at {
            if fw::put(&mut heard, *layer).is_none() {
                let reply = Probed {
                    layer: *layer,
                    toc: TocSource::None,
                    not_lazy: Some(crate::fetcher::fetch::NotLazy::Unreachable),
                    toc_file: None,
                    tarsplit_file: None,
                };
                found.push((reply, None));
            }
        }
        Ok(found)
    }

    /// One `Probe` of `fetcher`: the replies for the layers of `at`, once
    /// each (the outer error: the call; the inner one: what it sent).
    async fn probe_one(
        &self,
        fetcher: &Fetcher,
        at: &[u32],
        (again, parts): (bool, Parts),
    ) -> Result<ImageResult<Replies>, CallError> {
        // (the call carries the layers asked for, in order: a reply names
        // its layer by its position in the call)
        let asked: Vec<Blob> = at
            .iter()
            .filter_map(|i| self.blobs.get(*i as usize).cloned())
            .collect();
        let (mut conn, _connected) = fetcher.connection().await?;
        let mut replies =
            crate::idle::within(fetcher.idle, conn.probe(&asked, again, parts)).await?;
        let mut found: Replies = Vec::new();
        // (the layers replied to)
        let mut replied: Vec<u32> = Vec::new();
        while let Some((mut reply, fds)) =
            crate::idle::within(fetcher.idle, replies.probed()).await?
        {
            let Some(position) = fw::reply_place(at, &mut replied, reply.layer) else {
                continue;
            };
            reply.layer = position;
            if reply.toc != TocSource::Carried {
                found.push((reply, None));
                continue;
            }
            let mut files = fds.into_iter().map(Some).collect::<Vec<_>>();
            let mut take = |at: Option<u32>| {
                at.and_then(|at| files.get_mut(at as usize)?.take())
                    .map(File::from)
            };
            // (a canonical layer has no tar-split; what was not asked for
            // may be carried too)
            let toc = take(reply.toc_file);
            let ts = take(reply.tarsplit_file);
            let asked = match parts {
                Parts::Tarsplit => ts.is_some(),
                Parts::All | Parts::Toc => toc.is_some(),
            };
            if !asked
                || toc.is_some() != reply.toc_file.is_some()
                || ts.is_some() != reply.tarsplit_file.is_some()
            {
                return Ok(Err(ImageError::transfer(
                    &fetcher.name,
                    FailureClass::Invalid,
                    "a table of contents without its files",
                )));
            }
            let max = crate::pull::chunked::MAX_METADATA_COMPRESSED;
            let read = |file: File| {
                velarx_base::sealed::read_sealed_whole(&file, max).map_err(|w| {
                    ImageError::transfer(
                        &fetcher.name,
                        FailureClass::Invalid,
                        format!("the metadata of the layer {w}"),
                    )
                })
            };
            let metadata = match (
                toc.map_or(Ok(Vec::new()), read),
                ts.map_or(Ok(Vec::new()), read),
            ) {
                (Ok(t), Ok(m)) => (t, m),
                (Err(e), _) | (_, Err(e)) => return Ok(Err(e)),
            };
            found.push((reply, Some(metadata)));
        }
        Ok(Ok(found))
    }
}
