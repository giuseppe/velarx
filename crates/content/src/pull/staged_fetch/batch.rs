// SPDX-License-Identifier: Apache-2.0
//! The walk of the list for the files of a layer, in batches.

use super::fetcher::{failed_event, fault, fetcher_error, Breaker};
use super::reuse::Reuses;
use super::staged_file::{check_staged, give, lazy_read_only};
use super::staging::LayerStaging;
use super::StagedFetch;
use crate::fetcher::fetch::{EventKind, Urgency};
use crate::fetcher::fetch_client::{files_at, CallError};
use crate::pull::chunked;
use crate::pull::session::Session;
use std::fs::File;
use std::sync::Arc;
use velarx_base::sync::Locked;
use velarx_fetchwalk_core as fw;
use velarx_proto::transfer::{FailureClass, Step};
use velarx_storage::Toc;
use velarx_types::{ImageError, ImageResult, OciDescriptor};

/// Calls of `Fetch` a layer has in flight at once.
pub(super) const FETCHES_AT_ONCE: usize = 4;

/// Where the files of an eager pull go: its sink, the staging of the layer,
/// and the permits for the files taken in at once.
pub(super) type Eager<'a> = (
    &'a Arc<Session>,
    &'a Arc<LayerStaging>,
    &'a Arc<tokio::sync::Semaphore>,
);

/// Told the compressed bytes fetched so far.
type Progress<'a> = &'a (dyn Fn(u64) + Send + Sync);

/// Told the key of each file as soon as it is staged.
type Staged<'a> = &'a (dyn Fn(&str) + Send + Sync);

/// The name and the size of each file of a session that is known by its
/// fs-verity digest, by that digest.
type Names = std::collections::HashMap<String, (String, u64)>;

/// Whether the store holds the file of a key.  A lazy pull's file is staged
/// where the commit of another layer that has it too may take it (that
/// commit links it into the store, then its staged name goes): a file a
/// fetcher said it staged that is not there, or not as staged, is the
/// fetcher's lie only when the store does not have it.
pub type Committed = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// How a fetcher's reply to a request for files ended.
pub(super) enum Said {
    Fine,
    /// What it said is not so (a file staged that is not there, not a plain
    /// file, or that the sink refuses as wrong): the pull fails, naming the
    /// fetcher and the file
    Lied(String),
    /// What the engine could not do with it: the pull fails
    Failed(ImageError),
}

/// What a walk of the list for the files of a layer brought.
#[derive(Debug, Default, Clone)]
pub struct Walked {
    /// The compressed bytes the registry fetcher said it fetched
    pub bytes: u64,
    /// What the other fetchers brought (the compressed bytes they said
    /// they fetched, the files they staged), by name, in the order of the
    /// walk
    pub sources: Vec<velarx_proto::workload::BySource>,
}

impl Walked {
    /// `bytes` brought by the fetcher `by` (the origin: none).
    pub fn of(by: Option<&str>, bytes: u64) -> Walked {
        match by {
            None => Walked {
                bytes,
                ..Walked::default()
            },
            Some(name) => Walked {
                bytes: 0,
                sources: vec![velarx_proto::workload::BySource {
                    name: name.to_string(),
                    bytes,
                    files: 0,
                }],
            },
        }
    }

    /// What another walk brought, counted in.
    pub fn add(&mut self, other: Walked) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        for s in other.sources {
            match self.sources.iter_mut().find(|m| m.name == s.name) {
                Some(m) => {
                    m.bytes = m.bytes.saturating_add(s.bytes);
                    m.files += s.files;
                }
                None => self.sources.push(s),
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Sourced {
    /// The bytes and files of each fetcher but the registry fetcher, by its
    /// place in the list
    each: Vec<(std::sync::atomic::AtomicU64, std::sync::atomic::AtomicU64)>,
}

/// What the batches of a walk count in.
#[derive(Clone, Copy)]
pub(super) struct Counts<'a> {
    bytes: &'a std::sync::atomic::AtomicU64,
    progress: Progress<'a>,
    sourced: &'a Sourced,
    /// Told the key of each file as soon as it is staged
    staged: Staged<'a>,
    breaker: &'a Breaker,
    /// The origin is asked too
    with_origin: bool,
}

impl StagedFetch {
    /// Bring the files `keys` of `layer` (whose verified table of contents
    /// is `toc`, and `toc_z` as the layer has it) into its staging directory
    /// `staging` and give each to
    /// `sink`.  `progress` gets the compressed bytes fetched so far.  The
    /// staging of the layer is removed with `staging` once every file is
    /// given (unless a lazy pull staged the layer: then it is that pull's
    /// and stays); a failure leaves nothing of this call.
    pub async fn fetch_files(
        &self,
        staging: &Arc<LayerStaging>,
        layer: &OciDescriptor,
        toc: (&Toc, &[u8]),
        (keys, reuse): (Vec<String>, &Reuses),
        (sink, taking): (&Arc<Session>, &Arc<tokio::sync::Semaphore>),
        progress: Progress<'_>,
    ) -> ImageResult<Walked> {
        self.walk(
            layer,
            toc,
            (keys, reuse),
            (&staging.dir, Some((sink, staging, taking)), None),
            (Urgency::Wait, true),
            (progress, &|_| {}),
        )
        .await
    }

    /// [`StagedFetch::fetch_files`] of the fetchers before the origin
    /// only: the origin is not told of the layer, and what no other
    /// fetcher has is an error.  `toc` is a claim of one of them (the
    /// origin could not read ranges of the blob at its offsets).
    pub async fn fetch_from_sources(
        &self,
        staging: &Arc<LayerStaging>,
        layer: &OciDescriptor,
        toc: (&Toc, &[u8]),
        keys: Vec<String>,
        (sink, taking): (&Arc<Session>, &Arc<tokio::sync::Semaphore>),
        progress: Progress<'_>,
    ) -> ImageResult<Walked> {
        self.walk(
            layer,
            toc,
            (keys, &Reuses::default()),
            (&staging.dir, Some((sink, staging, taking)), None),
            (Urgency::Wait, false),
            (progress, &|_| {}),
        )
        .await
    }

    /// Bring the files `keys` of `layer` (whose verified table of contents
    /// is `toc`, and `toc_z` as the layer has it) into the staging directory
    /// of the layer of `stem` and leave
    /// them there, named as the object contract says: the staging of a lazy
    /// pull.  The caller holds the lease of the layer.  `staged` is told
    /// the key of each file as soon as it is staged (a miss waits for its
    /// file, not for the batch).  `committed` says whether the store has a
    /// file: one the commit of another layer took from the staging
    /// meanwhile.  Returns the compressed bytes fetched.
    pub async fn stage_files(
        &self,
        stem: &str,
        layer: &OciDescriptor,
        toc: (&Toc, &[u8]),
        keys: Vec<String>,
        (urgency, staged, committed): (Urgency, Staged<'_>, &Committed),
    ) -> ImageResult<Walked> {
        let dir = self.lazy_staging(stem).await?;
        self.walk(
            layer,
            toc,
            (keys, &Reuses::default()),
            (&dir, None, Some(committed)),
            (urgency, true),
            (&|_| {}, staged),
        )
        .await
    }

    /// Tell the fetchers of `layer` once, then walk the list for the files
    /// `keys` in batches: each staged file is given to the sink (and its
    /// name taken away from the staging unless it is `kept`), or left where
    /// it is staged (a lazy pull's, which `committed` the store may have
    /// taken).  The origin only `with_origin`.
    async fn walk(
        &self,
        layer: &OciDescriptor,
        (toc, toc_z): (&Toc, &[u8]),
        (keys, reuse): (Vec<String>, &Reuses),
        (dir, sink, committed): (&File, Option<Eager<'_>>, Option<&Committed>),
        (urgency, with_origin): (Urgency, bool),
        (progress, staged): (Progress<'_>, Staged<'_>),
    ) -> ImageResult<Walked> {
        let name = layer.digest.to_string();
        let breaker = Breaker::new(self.fetchers.len());
        self.tell(layer, (dir, Some(toc_z)), &breaker, with_origin)
            .await?;
        // (the names and sizes the files of a session are staged by: a lazy
        // pull's files stay where they are staged, and a table of 120,000
        // entries is not walked for each group of files it asks for)
        let names: Names = match sink {
            Some(_) => toc
                .entries
                .iter()
                .filter(|e| e.has_content() && e.verity().is_some())
                .filter_map(|e| Some((e.content_key()?, (e.name.clone(), e.size))))
                .collect(),
            None => Default::default(),
        };
        let bytes = std::sync::atomic::AtomicU64::new(0);
        let sourced = Sourced {
            each: self.fetchers.iter().map(|_| Default::default()).collect(),
        };
        {
            use futures::{StreamExt, TryStreamExt};
            let (names, bytes, name) = (&names, &bytes, name.as_str());
            let (sourced, breaker) = (&sourced, &breaker);
            let batches: Vec<Vec<String>> = keys
                .chunks(self.max_objects)
                .map(<[String]>::to_vec)
                .collect();
            futures::stream::iter(batches)
                .map(|batch: Vec<String>| async move {
                    let counts = Counts {
                        bytes,
                        progress,
                        sourced,
                        staged,
                        breaker,
                        with_origin,
                    };
                    self.fetch_batch(
                        name,
                        (&batch, reuse),
                        (dir, names, committed),
                        sink,
                        urgency,
                        counts,
                    )
                    .await
                })
                .buffer_unordered(FETCHES_AT_ONCE)
                .try_collect::<Vec<()>>()
                .await?;
        }
        Ok(Walked {
            bytes: bytes.into_inner(),
            sources: self
                .fetchers
                .iter()
                .zip(sourced.each)
                .enumerate()
                .filter(|(at, _)| Some(*at) != self.origin)
                .map(
                    |(_, (f, (bytes, files)))| velarx_proto::workload::BySource {
                        name: f.name.clone(),
                        bytes: bytes.into_inner(),
                        files: files.into_inner(),
                    },
                )
                .collect(),
        })
    }

    /// One batch of files of `layer`: the list walked, each fetcher asked
    /// for what the ones before it did not stage; every file is given once.
    async fn fetch_batch(
        &self,
        layer: &str,
        (batch, reuse): (&[String], &Reuses),
        (dir, names, committed): (&File, &Names, Option<&Committed>),
        sink: Option<Eager<'_>>,
        urgency: Urgency,
        counts: Counts<'_>,
    ) -> ImageResult<()> {
        let Counts {
            bytes,
            progress,
            sourced,
            staged,
            breaker,
            with_origin,
        } = counts;
        let mut given = vec![false; batch.len()];
        let mut failure: Option<ImageError> = None;
        let mut fatal: Option<ImageError> = None;
        for (at, fetcher) in
            self.fetchers.iter().enumerate().filter(|(at, _)| {
                fw::asks(breaker.usable(*at), with_origin, Some(*at) == self.origin)
            })
        {
            let left = fw::wanted(&given);
            if left.is_empty() {
                break;
            }
            let asked: Vec<String> = left.iter().map(|i| batch[*i].clone()).collect();
            // (the highest total of bytes told for each object, by its
            // place in `asked`, and the files this call has taken in)
            let mut seen = vec![0u64; left.len()];
            let mut queued = vec![false; batch.len()];
            // (the bytes of `object` are `so_far`: what is new since the
            // last time is counted, as moved by this fetcher; the highest
            // count told is what it moved, a lower one adds nothing)
            let count = |seen: &mut [u64], object: u32, so_far: u64| {
                use std::sync::atomic::Ordering::Relaxed;
                let n = fw::count(seen, object as usize, so_far);
                let counter = if Some(at) == self.origin {
                    bytes
                } else {
                    &sourced.each[at].0
                };
                // (the number is the fetcher's: no wrap)
                let _ = counter.try_update(Relaxed, Relaxed, |c| Some(c.saturating_add(n)));
                progress(
                    bytes.load(Relaxed)
                        + sourced.each.iter().map(|e| e.0.load(Relaxed)).sum::<u64>(),
                );
            };
            // (a file is given: the pull knows it, and what a fetcher other
            // than the registry fetcher brought is counted)
            let mark = |given: &mut [bool], i: usize| {
                given[i] = true;
                staged(&batch[i]);
                if Some(at) != self.origin {
                    use std::sync::atomic::Ordering::Relaxed;
                    sourced.each[at].1.fetch_add(1, Relaxed);
                }
            };
            // (a file handed over was taken in, or not)
            let landed = |done: Result<(usize, ImageResult<()>), tokio::task::JoinError>,
                          given: &mut [bool]| {
                let (i, taken) = match done {
                    Ok(done) => done,
                    Err(e) => {
                        return Some(Said::Failed(ImageError::Layer(format!(
                            "a handed over file: {e}"
                        ))))
                    }
                };
                match taken {
                    Ok(()) => {
                        if let Some((_, layer, _)) = sink {
                            layer.placed_by(&batch[i], &fetcher.name);
                        }
                        mark(given, i);
                        None
                    }
                    Err(e @ (ImageError::Contradicted(_) | ImageError::Layer(_))) => {
                        Some(Said::Lied(format!("{}: {e}", batch[i])))
                    }
                    Err(e) => Some(Said::Failed(e)),
                }
            };
            let handover = fetcher.handover && sink.is_some();
            // (the files handed over are taken in beside the call)
            let mut taken = tokio::task::JoinSet::new();
            let walked = async {
                let (mut conn, _connected) = fetcher.connection().await?;
                let (hints, sources) = if fetcher.reuse {
                    reuse.of(&asked)?
                } else {
                    (Vec::new(), Vec::new())
                };
                let mut replies = crate::idle::within(
                    fetcher.idle,
                    conn.fetch(layer, &asked, urgency, (&hints, sources), handover),
                )
                .await?;
                while let Some((event, fds)) =
                    crate::idle::within(fetcher.idle, replies.event()).await?
                {
                    match event.kind {
                        EventKind::Staged if event.files.is_some() => {
                            let (Some((sink, _, taking)), Some(places), true) =
                                (sink, &event.files, handover)
                            else {
                                return Ok(Said::Lied(
                                    "a file handed over to a call that did not ask".into(),
                                ));
                            };
                            let files = match files_at(places, fds) {
                                Ok(files) if files.len() == event.objects.len() => files,
                                Ok(_) => {
                                    return Ok(Said::Lied(
                                        "a file for each object is not what it handed over".into(),
                                    ))
                                }
                                Err(e) => return Ok(Said::Lied(e.to_string())),
                            };
                            for (j, file) in event.objects.iter().zip(files) {
                                let i = match fw::offer(&left, &given, &mut queued, *j as usize) {
                                    fw::Offer::Outside => {
                                        return Ok(Said::Lied(
                                            "an event for a file that was not asked".into(),
                                        ))
                                    }
                                    fw::Offer::Skip => continue,
                                    fw::Offer::Take(i) => i,
                                };
                                let key = batch[i].clone();
                                let name = names.get(&key).map(|(name, _)| name.clone());
                                let sink = sink.clone();
                                let permit = taking.clone().acquire_owned().await.map_err(|e| {
                                    CallError::Protocol(format!("the files taken in: {e}"))
                                })?;
                                taken.spawn_blocking(move || {
                                    let taken =
                                        chunked::take_handed(file, (&key, name.as_deref()), &sink);
                                    drop(permit);
                                    (i, taken)
                                });
                            }
                            while let Some(done) = taken.try_join_next() {
                                if let Some(said) = landed(done, &mut given) {
                                    return Ok(said);
                                }
                            }
                        }
                        EventKind::Staged => {
                            // (a file that was staged says its bytes with
                            // its name, for its first place)
                            if let (Some(&first), Some(so_far)) =
                                (event.objects.first(), event.bytes)
                            {
                                count(&mut seen, first, so_far);
                            }
                            for j in event.objects {
                                let i = match fw::offer(&left, &given, &mut queued, j as usize) {
                                    fw::Offer::Outside => {
                                        return Ok(Said::Lied(
                                            "an event for a file that was not asked".into(),
                                        ))
                                    }
                                    fw::Offer::Skip => continue,
                                    fw::Offer::Take(i) => i,
                                };
                                // (what a fetcher says is staged is not
                                // believed: the file is there, a plain file
                                // of the staging, and what the sink makes of
                                // it is its own to say; a fetcher that is
                                // wrong fails the pull)
                                match sink {
                                    // (a lazy pull's file stays where it is
                                    // staged, named as the contract says)
                                    None => {
                                        let (dir, key) = (dir.try_clone()?, batch[i].clone());
                                        let (verity, euid) = (self.verity, self.euid);
                                        let committed = committed.cloned();
                                        let checked = tokio::task::spawn_blocking(move || {
                                            let checked = check_staged(&dir, &key, (verity, euid))
                                                .and_then(|file| lazy_read_only(&file));
                                            // (the commit of another layer that
                                            // has the file took it meanwhile: it
                                            // linked it into the store before
                                            // its staged name went, and the file
                                            // is there, not a lie of the fetcher)
                                            match checked {
                                                Err(_) if committed.is_some_and(|c| c(&key)) => {
                                                    Ok(())
                                                }
                                                checked => checked,
                                            }
                                        })
                                        .await
                                        .map_err(|e| {
                                            ImageError::Layer(format!("a staged file: {e}"))
                                        })
                                        .and_then(|r| r);
                                        if let Err(e) = checked {
                                            return Ok(Said::Lied(format!("{}: {e}", batch[i])));
                                        }
                                        self.placed.locked().insert(
                                            (layer.to_string(), batch[i].clone()),
                                            fetcher.name.clone(),
                                        );
                                        mark(&mut given, i);
                                    }
                                    // (taken in beside the call, as many at once
                                    // as the files handed over are: the replies
                                    // of the fetcher are read meanwhile)
                                    Some((sink, layer, taking)) => {
                                        let key = batch[i].clone();
                                        let (layer, sink) = (layer.clone(), sink.clone());
                                        let named = names.get(&key).cloned();
                                        let owner = (self.verity, self.euid);
                                        let permit =
                                            taking.clone().acquire_owned().await.map_err(|e| {
                                                CallError::Protocol(format!(
                                                    "the files taken in: {e}"
                                                ))
                                            })?;
                                        taken.spawn_blocking(move || {
                                            let named =
                                                named.as_ref().map(|(n, s)| (n.as_str(), *s));
                                            let gave = give(&layer, &key, named, &sink, owner);
                                            drop(permit);
                                            (i, gave)
                                        });
                                    }
                                }
                            }
                            while let Some(done) = taken.try_join_next() {
                                if let Some(said) = landed(done, &mut given) {
                                    return Ok(said);
                                }
                            }
                        }
                        // (what the registry fetcher fetched, and what the
                        // fetchers before it brought)
                        EventKind::Progress => {
                            // (the bytes of one object so far, or of
                            // none: a beat adds none)
                            let [object] = event.objects[..] else {
                                continue;
                            };
                            count(&mut seen, object, event.bytes.unwrap_or(0));
                        }
                        // (the next fetcher is asked for them)
                        EventKind::Failed => {
                            let (err, step) =
                                failed_event(&fetcher.name, Some(at) == self.origin, &event);
                            match step {
                                Step::Next => failure = Some(err),
                                // (the call is read to its end: the fetcher
                                // has stopped writing when the pull fails)
                                Step::Fail => {
                                    fatal.get_or_insert(err);
                                }
                            }
                        }
                        EventKind::Unavailable | EventKind::Unknown => {}
                    }
                }
                while let Some(done) = taken.join_next().await {
                    if let Some(said) = landed(done, &mut given) {
                        return Ok(said);
                    }
                }
                Ok::<_, CallError>(Said::Fine)
            };
            let walked = walked.await;
            // (a call that failed leaves no file being taken in; those
            // that were taken in are given, and not asked of the next
            // fetcher)
            let mut drained = None;
            while let Some(done) = taken.join_next().await {
                if let Some(said) = landed(done, &mut given) {
                    drained.get_or_insert(said);
                }
            }
            // (a file taken in meanwhile that is not what was said, or that
            // the engine could not take in, ends the pull as in the call)
            let walked = match (walked, drained) {
                (Err(_), Some(said)) => Ok(said),
                (walked, _) => walked,
            };
            // (what a fetcher other than the registry fetcher sent of a file
            // it did not stage is thrown away: not counted as brought by it)
            if Some(at) != self.origin {
                let lost = fw::lost(&seen, &left, &given);
                let _ = sourced.each[at].0.try_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |c| Some(c.saturating_sub(lost)),
                );
            }
            let mut said = None;
            let mut call = None;
            let ended = match walked {
                Ok(Said::Fine) => fw::Ended::Fine,
                Ok(Said::Failed(e)) => {
                    said = Some(e);
                    fw::Ended::Failed
                }
                // (the transfer was complete and the file is not)
                Ok(Said::Lied(why)) => {
                    said = Some(ImageError::transfer(
                        &fetcher.name,
                        FailureClass::Invalid,
                        format!("it staged {why}"),
                    ));
                    fw::Ended::Lied
                }
                Err(e) => {
                    let fault = fault(&e);
                    call = Some(e);
                    fw::Ended::Fault(fault)
                }
            };
            match fw::after_call(fatal.is_some(), ended, Some(at) == self.origin) {
                fw::Outcome::Fatal => {
                    if let Some(e) = fatal.take() {
                        return Err(e);
                    }
                }
                // (the pull fails, and no other fetcher is asked)
                fw::Outcome::Failed | fw::Outcome::Lied => {
                    if let Some(e) = said {
                        return Err(e);
                    }
                }
                fw::Outcome::Refused => {
                    if let Some(e) = call {
                        return Err(fetcher_error(&fetcher.name, e));
                    }
                }
                fw::Outcome::Next(_) => {
                    if let Some(e) = call {
                        self.untell(layer, at, &e);
                        breaker.trip(at, fetcher, &e);
                        // (the cause, when no other fetcher brings the files)
                        failure.get_or_insert_with(|| fetcher_error(&fetcher.name, e));
                    }
                }
            }
        }
        match (
            fw::finish(&given, failure.is_some(), breaker.any_tripped()),
            failure,
        ) {
            (fw::Finish::Whole, _) => Ok(()),
            (fw::Finish::Cause(_), Some(e)) => Err(e),
            // (every fetcher answered: it has not; only the origin's own
            // `not_found`, a failed event, says it does not exist)
            (fw::Finish::Cause(i) | fw::Finish::Nobody(i), _) => Err(ImageError::transfer_of(
                self.last_name(),
                batch[i].clone(),
                FailureClass::Unavailable,
                "no fetcher has it",
            )),
            (fw::Finish::Unasked(i), _) => {
                let broken: Vec<String> = self
                    .fetchers
                    .iter()
                    .zip(&breaker.why)
                    .filter_map(|(f, why)| {
                        let why = why.locked().clone()?;
                        Some(format!("{}: {why}", f.name))
                    })
                    .collect();
                Err(ImageError::transfer_of(
                    self.last_name(),
                    batch[i].clone(),
                    FailureClass::Transient,
                    format!("no fetcher has it (not asked: {})", broken.join("; ")),
                ))
            }
        }
    }
}
