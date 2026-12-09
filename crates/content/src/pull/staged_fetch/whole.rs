// SPDX-License-Identifier: Apache-2.0
//! A layer with no table of contents, unpacked whole by the origin.

use super::fetcher::{by, failure_step, fetcher_error, Breaker};
use super::staged_file::read_beneath;
use super::staging::LayerStaging;
use super::StagedFetch;
use crate::fetcher::fetch::EventKind;
use crate::fetcher::fetch_client::{files_at, CallError};
use crate::pull::chunked::Intake;
use velarx_proto::transfer::FailureClass;
use velarx_storage::Toc;
use velarx_types::{ImageError, ImageResult, OciDescriptor};

/// A layer the origin unpacked whole, as [`StagedFetch::fetch_whole`] took
/// it: its files went to the intake.
pub struct Whole {
    /// The table of contents the origin claims
    pub toc: Toc,
    /// The compressed tar-split
    pub tarsplit: Vec<u8>,
    /// The compressed bytes fetched
    pub bytes: u64,
}

impl StagedFetch {
    /// Bring the whole of `layer`, which has no table of contents, from the
    /// origin: it unpacks the layer, the files it hands over go to `intake`
    /// as they come, and the table of contents it claims and the tar-split
    /// are read from the staging `staging` at the end.  Nothing of it is
    /// believed: the caller recreates the stream from the tar-split and the
    /// files and checks it.
    pub async fn fetch_whole(
        &self,
        staging: &LayerStaging,
        layer: &OciDescriptor,
        progress: &(dyn Fn(u64) + Send + Sync),
        intake: &Intake,
    ) -> ImageResult<Whole> {
        use crate::fetcher::fetch::{TARSPLIT, TOC_CLAIM};
        let name = layer.digest.to_string();
        let breaker = Breaker::new(self.fetchers.len());
        self.tell(layer, (&staging.dir, None), &breaker, true)
            .await?;
        let Some(at) = self.origin else {
            return Err(ImageError::transfer_of(
                self.last_name(),
                name,
                FailureClass::Unavailable,
                "no source has a table of contents of the layer, and `registry` is not one of them",
            ));
        };
        let fetcher = &self.fetchers[at];
        let mut bytes = 0u64;
        let mut fatal: Option<ImageError> = None;
        let walked = async {
            let (mut conn, _connected) = fetcher.connection().await?;
            let mut replies = crate::idle::within(fetcher.idle, conn.unpack(&name)).await?;
            loop {
                match crate::idle::within(fetcher.idle, replies.event()).await {
                    // (cumulative bytes of the blob; a beat repeats what was
                    // said)
                    Ok(Some((event, _))) if event.kind == EventKind::Progress => {
                        bytes = bytes.max(event.bytes.unwrap_or(0));
                        progress(bytes);
                    }
                    Ok(Some((event, fds))) if event.kind == EventKind::Staged => {
                        // (a file that cannot be taken in is the engine's
                        // failure, not the fetcher's)
                        let files = files_at(event.files.as_deref().unwrap_or_default(), fds)?;
                        for file in files {
                            if let Err(e) = intake.give(file).await {
                                fatal.get_or_insert(e.into());
                                break;
                            }
                        }
                        if fatal.is_some() {
                            break;
                        }
                    }
                    // (an event of another kind is of no use to an unpack)
                    Ok(Some(_)) => {}
                    // (the last reply: the names are given)
                    Ok(None) => break,
                    Err(CallError::Fetcher(crate::fetcher::fetch::FetcherError::Failed {
                        failure: said,
                    })) => {
                        fatal.get_or_insert(failure_step(&fetcher.name, true, said).0);
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok::<_, CallError>(())
        };
        let walked = walked.await;
        if let Some(e) = fatal.take() {
            return Err(e);
        }
        if let Err(e) = walked {
            self.untell(&name, at, &e);
            return Err(fetcher_error(&fetcher.name, e));
        }
        let (dir, indexer, euid) = (staging.dir.try_clone()?, fetcher.name.clone(), self.euid);
        tokio::task::spawn_blocking(move || {
            let claim = read_beneath(&dir, TOC_CLAIM, crate::pull::chunked::MAX_TOC_JSON, euid)
                .map_err(|e| by(&indexer, &name, e))?;
            let tarsplit = read_beneath(
                &dir,
                TARSPLIT,
                crate::pull::chunked::MAX_METADATA_COMPRESSED,
                euid,
            )
            .map_err(|e| by(&indexer, &name, e))?;
            let toc: Toc = serde_json::from_slice(&claim).map_err(|e| {
                ImageError::transfer_of(
                    &indexer,
                    name.clone(),
                    FailureClass::Invalid,
                    format!("the table of contents it made: {e}"),
                )
            })?;
            if let Some(problem) = crate::pull::entry::toc_problem(&toc.entries) {
                return Err(ImageError::transfer_of(
                    &indexer,
                    name,
                    FailureClass::Invalid,
                    problem,
                ));
            }
            Ok::<_, ImageError>(Whole {
                toc,
                tarsplit,
                bytes,
            })
        })
        .await
        .map_err(|e| ImageError::Layer(format!("the files of a layer: {e}")))?
    }
}
