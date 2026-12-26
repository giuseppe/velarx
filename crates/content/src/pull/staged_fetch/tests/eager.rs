// SPDX-License-Identifier: Apache-2.0
//! The files of an eager pull, taken in by its session.

use super::*;

/// A fetcher that says every file is staged and stages none.
struct Lies;

#[async_trait]
impl StagingFetcher for Lies {
    fn described(&self) -> Described {
        described_for_tests()
    }

    async fn fetch(
        &self,
        _scope: &Scope,
        _layer: &crate::serve_fetch::LayerScope,
        call: crate::serve_fetch::FetchCall,
        out: &Out<Event>,
    ) -> Result<(), FetcherError> {
        say_staged(&call, out).await
    }
}

/// A fetcher that stages other bytes than its names say.
struct Wrong;

#[async_trait]
impl StagingFetcher for Wrong {
    fn described(&self) -> Described {
        described_for_tests()
    }

    async fn fetch(
        &self,
        _scope: &Scope,
        layer: &crate::serve_fetch::LayerScope,
        call: crate::serve_fetch::FetchCall,
        out: &Out<Event>,
    ) -> Result<(), FetcherError> {
        stage_all(layer, &call, out, true).await
    }
}

/// A pull whose files wait in a session (an eager pull) and the sink of
/// it, on a store with no fs-verity.
fn eager(root: &Path) -> (Arc<crate::pull::session::Session>, Arc<Session>) {
    let store = Arc::new(velarx_storage::FileStore::new(root.join("objects")).unwrap());
    let session = crate::pull::session::Session::create(root, store).unwrap();
    let sink: Arc<Session> = session.clone();
    (session, sink)
}

/// The first fetcher of a walk that stages as `Stages`, then a walk of
/// the file `n` into a session: the walk's result and the session.
async fn eager_walk(
    before: Arc<dyn StagingFetcher>,
    n: u8,
    root: &Path,
) -> (
    ImageResult<Walked>,
    Arc<crate::pull::session::Session>,
    String,
    Vec<LocalFetcher>,
) {
    eager_walk_to(before, Arc::new(Stages), n, root, TEST_IDLE).await
}

/// [`eager_walk`] with the fetcher `end` last, and the first one silent
/// for `idle` at most.
async fn eager_walk_to(
    before: Arc<dyn StagingFetcher>,
    end: Arc<dyn StagingFetcher>,
    n: u8,
    root: &Path,
    idle: std::time::Duration,
) -> (
    ImageResult<Walked>,
    Arc<crate::pull::session::Session>,
    String,
    Vec<LocalFetcher>,
) {
    let (staged, keep) = walk_idle(vec![("first", before)], end, root, idle).await;
    let (desc, toc) = layer_and_toc();
    let name = key_of(n);
    let (session, sink) = eager(root);
    let layer = staged.open_layer(&desc).await.unwrap();
    let walked = staged
        .fetch_files(
            &layer,
            &desc,
            (&toc, &toc_z(&toc)),
            (vec![name.clone()], &Reuses::default()),
            (&sink, &Arc::new(tokio::sync::Semaphore::new(2))),
            &|_| {},
        )
        .await;
    (walked, session, name, keep)
}

/// A fetcher that says a file is staged and did not stage it has
/// finished a transfer with a file that is not there: the pull fails,
/// naming the fetcher and the file, and no other fetcher is asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_said_to_be_staged_that_is_not_fails_the_pull_naming_the_fetcher() {
    let root = tempfile::tempdir().unwrap();
    let (walked, session, name, _keep) = eager_walk(Arc::new(Lies), 1, root.path()).await;
    let e = walked.unwrap_err().to_string();
    assert!(e.contains("first") && e.contains(&name), "{e}");
    assert!(!session.has_staged(&name));
    assert!(session.commit(None).unwrap().is_empty());
}

/// A fetcher that stages other bytes than its name says: the commit (the
/// one pass that reads a file the kernel does not measure) refuses it,
/// the pull fails naming the fetcher and the file, the next fetcher is
/// not asked, and nothing is named in the store.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_staged_with_wrong_bytes_fails_the_pull_naming_the_fetcher() {
    let root = tempfile::tempdir().unwrap();
    let (walked, session, name, _keep) = eager_walk(Arc::new(Wrong), 3, root.path()).await;
    walked.unwrap();
    let e = session.commit(None).unwrap_err().to_string();
    assert!(e.contains("first") && e.contains(&name), "{e}");
    assert!(!session.puts().contains_local(&name));
    assert!(!has_objects(root.path()), "nothing is named in the store");
}

/// A fetcher that took away the file it staged: the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_taken_away_after_it_was_staged_fails_the_pull_naming_the_fetcher() {
    let root = tempfile::tempdir().unwrap();
    let (walked, session, name, _keep) = eager_walk(Arc::new(Stages), 4, root.path()).await;
    walked.unwrap();
    let rel = staged_rel(&name).unwrap();
    for entry in std::fs::read_dir(root.path().join(LAYERS)).unwrap() {
        let _ = std::fs::remove_file(entry.unwrap().path().join(&rel));
    }
    let e = session.commit(None).unwrap_err().to_string();
    assert!(e.contains("first") && e.contains(&name), "{e}");
    assert!(!has_objects(root.path()), "nothing is named in the store");
}

/// A fetcher that hands over the files it is asked for as descriptors of
/// one event, the bytes they are named by or, with `wrong`, others, and
/// with `short`, one descriptor less than the objects and with `extra`
/// that many descriptors more.  With `silent` it does not announce
/// `handover`; `asked` is whether it was called with it.
#[derive(Default)]
struct HandsOver {
    wrong: bool,
    short: bool,
    extra: usize,
    silent: bool,
    /// It says nothing after the files, for longer than it may
    stalls: bool,
    asked: AtomicBool,
}

#[async_trait]
impl StagingFetcher for HandsOver {
    fn described(&self) -> Described {
        let mut capabilities = Vec::new();
        if !self.silent {
            capabilities.push("handover".into());
        }
        Described {
            capabilities,
            ..described_for_tests()
        }
    }

    async fn fetch(
        &self,
        _scope: &Scope,
        _layer: &crate::serve_fetch::LayerScope,
        call: crate::serve_fetch::FetchCall,
        out: &Out<Event>,
    ) -> Result<(), FetcherError> {
        self.asked.store(call.handover, Ordering::Relaxed);
        let mut files: Vec<OwnedFd> = call
            .objects
            .iter()
            .map(|name| {
                let body = (0..=255u8)
                    .map(body_of)
                    .find(|b| &key_text(b) == name)
                    .unwrap_or_default();
                in_memory(if self.wrong { b"not it" } else { &body })
            })
            .collect();
        let objects: Vec<u32> = (0..files.len() as u32).collect();
        if self.short {
            files.pop();
        }
        let places = (0..files.len() as u32).collect();
        files.extend((0..self.extra).map(|_| in_memory(b"more")));
        let event = Event {
            files: Some(places),
            objects,
            ..Event::of(EventKind::Staged)
        };
        out.send_with(event, files)
            .await
            .map_err(|_| FetcherError::failed("gone"))?;
        if self.stalls {
            // (the thread of this call does not return to the runtime)
            std::thread::sleep(STALL);
        }
        Ok(())
    }
}

/// How long a fetcher may be silent in the tests of a call that fails, and
/// how long the stalling fetcher is (the first event has the whole of
/// `IDLE` to arrive in).
const IDLE: std::time::Duration = std::time::Duration::from_millis(1000);
const STALL: std::time::Duration = std::time::Duration::from_millis(1500);

/// A fetcher that names each file it stages twice in one event.
struct NamesTwice;

#[async_trait]
impl StagingFetcher for NamesTwice {
    fn described(&self) -> Described {
        described_for_tests()
    }

    async fn fetch(
        &self,
        _scope: &Scope,
        layer: &crate::serve_fetch::LayerScope,
        call: crate::serve_fetch::FetchCall,
        out: &Out<Event>,
    ) -> Result<(), FetcherError> {
        stage_names(layer, &call, false)?;
        let each = 0..call.objects.len() as u32;
        let event = Event {
            objects: each.clone().chain(each).collect(),
            ..Event::of(EventKind::Staged)
        };
        out.send(event)
            .await
            .map_err(|_| FetcherError::failed("gone"))
    }
}

/// A fetcher that stages as `Stages` and counts the calls it is given.
#[derive(Default)]
struct Counted(std::sync::atomic::AtomicUsize);

#[async_trait]
impl StagingFetcher for Counted {
    fn described(&self) -> Described {
        described_for_tests()
    }

    async fn fetch(
        &self,
        _scope: &Scope,
        layer: &crate::serve_fetch::LayerScope,
        call: crate::serve_fetch::FetchCall,
        out: &Out<Event>,
    ) -> Result<(), FetcherError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        stage_all(layer, &call, out, false).await
    }
}

/// A file a fetcher names twice in one event is taken in once: the second
/// name is not a file that is gone, and the pull does not fail.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_named_twice_in_one_event_is_taken_in_once() {
    let root = tempfile::tempdir().unwrap();
    let (walked, session, name, _keep) = eager_walk(Arc::new(NamesTwice), 10, root.path()).await;
    let walked = walked.unwrap();
    assert!(session.has_staged(&name));
    let first = walked.sources.iter().find(|s| s.name == "first").unwrap();
    assert_eq!(first.files, 1, "{walked:?}");
}

/// A file taken in beside a call that then fails (here: the fetcher goes
/// silent) is given: the next fetcher is not asked for it again, and the
/// fetcher that brought it is credited with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_taken_in_before_the_call_failed_is_not_asked_again() {
    let root = tempfile::tempdir().unwrap();
    let handing = Arc::new(HandsOver {
        stalls: true,
        ..Default::default()
    });
    let end = Arc::new(Counted::default());
    let (walked, session, name, _keep) =
        eager_walk_to(handing, end.clone(), 11, root.path(), IDLE).await;
    let walked = walked.unwrap();
    assert!(session.has_staged(&name));
    assert_eq!(
        end.0.load(Ordering::SeqCst),
        0,
        "the next fetcher was asked"
    );
    let first = walked.sources.iter().find(|s| s.name == "first").unwrap();
    assert_eq!(first.files, 1, "{walked:?}");
}

/// The files a fetcher hands over are copied by the engine, known by
/// the digest of the bytes it read, and named nowhere in the staging of
/// the layer: the commit names them in the store.
#[tokio::test(flavor = "multi_thread")]
async fn the_files_a_fetcher_hands_over_are_taken_in_and_committed() {
    let root = tempfile::tempdir().unwrap();
    let handing = Arc::new(HandsOver::default());
    let (walked, session, name, _keep) = eager_walk(handing, 5, root.path()).await;
    walked.unwrap();
    assert!(session.has_staged(&name));
    let rel = staged_rel(&name).unwrap();
    for entry in std::fs::read_dir(root.path().join(LAYERS)).unwrap() {
        assert!(!entry.unwrap().path().join(&rel).exists());
    }
    let committed = session.commit(None).unwrap();
    assert_eq!(committed.len(), 1);
    assert_eq!(committed[0].digest, name);
    assert!(session.puts().contains_local(&committed[0].object.verity));
}

/// A fetcher that hands over other bytes than the name says: the pull
/// fails naming the fetcher and the file, and nothing is staged.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_handed_over_with_wrong_bytes_fails_the_pull_naming_the_fetcher() {
    let root = tempfile::tempdir().unwrap();
    let handing = Arc::new(HandsOver {
        wrong: true,
        ..Default::default()
    });
    let (walked, session, name, _keep) = eager_walk(handing, 6, root.path()).await;
    let e = walked.unwrap_err().to_string();
    assert!(e.contains("first") && e.contains(&name), "{e}");
    assert!(!session.has_staged(&name));
    assert!(!has_objects(root.path()), "nothing is named in the store");
}

/// An event of files with fewer descriptors than objects is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_event_that_hands_over_fewer_files_than_objects_fails_the_pull() {
    let root = tempfile::tempdir().unwrap();
    let handing = Arc::new(HandsOver {
        short: true,
        ..Default::default()
    });
    let (walked, session, name, _keep) = eager_walk(handing, 7, root.path()).await;
    let e = walked.unwrap_err().to_string();
    assert!(e.contains("first"), "{e}");
    assert!(!session.has_staged(&name));
}

/// A fetcher that does not announce `handover` is not called with it, and
/// files it hands over all the same are refused: the engine takes the
/// descriptors of the calls that asked for them.
#[tokio::test(flavor = "multi_thread")]
async fn files_handed_over_to_a_call_that_did_not_ask_fail_the_pull() {
    let root = tempfile::tempdir().unwrap();
    let handing = Arc::new(HandsOver {
        silent: true,
        ..Default::default()
    });
    let (walked, session, name, _keep) = eager_walk(handing.clone(), 8, root.path()).await;
    assert!(!handing.asked.load(Ordering::Relaxed));
    let e = walked.unwrap_err().to_string();
    assert!(e.contains("first") && e.contains("did not ask"), "{e}");
    assert!(!session.has_staged(&name));
}

/// A message has at most 16 descriptors, as the interface says: an event
/// with more is refused, though it names only the ones it needs.
#[tokio::test(flavor = "multi_thread")]
async fn an_event_with_more_descriptors_than_a_message_has_fails_the_pull() {
    let root = tempfile::tempdir().unwrap();
    let handing = Arc::new(HandsOver {
        extra: MAX_FDS,
        ..Default::default()
    });
    let (walked, session, name, _keep) = eager_walk(handing, 9, root.path()).await;
    let e = walked.unwrap_err().to_string();
    assert!(e.contains("first"), "{e}");
    assert!(!session.has_staged(&name));
}

/// Whether the store under `root` has a file.
fn has_objects(root: &Path) -> bool {
    fn files(dir: &Path) -> bool {
        std::fs::read_dir(dir)
            .is_ok_and(|d| d.flatten().any(|e| e.path().is_file() || files(&e.path())))
    }
    files(&root.join("objects"))
}

/// A fetcher that fails to transfer (a peer that was away) is skipped:
/// the next fetcher of the list stages the file.
#[tokio::test(flavor = "multi_thread")]
async fn a_fetcher_that_fails_leaves_the_file_to_the_next_fetcher() {
    let root = tempfile::tempdir().unwrap();
    let (walked, session, name, _keep) =
        eager_walk(Arc::new(Flaky::default()), 2, root.path()).await;
    walked.unwrap();
    assert!(session.has_staged(&name));
}

/// A file taken in beside a call that then fails, and that is not what
/// its name says, ends the pull naming the fetcher: the next fetcher is not
/// asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_taken_in_wrong_before_the_call_failed_fails_the_pull() {
    let root = tempfile::tempdir().unwrap();
    let handing = Arc::new(HandsOver {
        stalls: true,
        wrong: true,
        ..Default::default()
    });
    let end = Arc::new(Counted::default());
    let (walked, session, name, _keep) =
        eager_walk_to(handing, end.clone(), 12, root.path(), IDLE).await;
    let e = walked.unwrap_err().to_string();
    assert!(e.contains("first") && e.contains(&name), "{e}");
    assert_eq!(
        end.0.load(Ordering::SeqCst),
        0,
        "the next fetcher was asked"
    );
    assert!(!session.has_staged(&name));
}

/// What the commit of a lazy layer does to a file a fetcher staged in the
/// staging it shares with an eager pull, before the fetcher says so.
#[derive(Clone, Copy)]
enum Commit {
    /// It linked the file into the store and its staged name went
    Took,
    /// It linked the file into the store: the staged name is still there
    Linking,
    /// The staged name went and the store does not have the file
    Lost,
    /// Nothing
    Nothing,
}

/// A fetcher that stages the file `body` as its fs-verity digest, and before
/// it says so the commit does what `Commit` says (`store`: the objects).
struct CommittedMeanwhile {
    body: Vec<u8>,
    store: std::path::PathBuf,
    commit: Commit,
}

#[async_trait]
impl StagingFetcher for CommittedMeanwhile {
    fn described(&self) -> Described {
        described_for_tests()
    }

    async fn fetch(
        &self,
        _scope: &Scope,
        layer: &crate::serve_fetch::LayerScope,
        call: crate::serve_fetch::FetchCall,
        out: &Out<Event>,
    ) -> Result<(), FetcherError> {
        let failed = |e: std::io::Error| FetcherError::failed(e.to_string());
        for name in &call.objects {
            let rel = staged_rel(name).unwrap();
            let staged = velarx_sys::fd::proc_path(&layer.staging).join(&rel);
            std::fs::create_dir_all(staged.parent().unwrap()).map_err(failed)?;
            std::fs::write(&staged, &self.body).map_err(failed)?;
            let object = velarx_storage::Object::new(name, false).unwrap();
            let stored = self.store.join(object.rel());
            if matches!(self.commit, Commit::Took | Commit::Linking) {
                std::fs::create_dir_all(stored.parent().unwrap()).map_err(failed)?;
                std::fs::hard_link(&staged, &stored).map_err(failed)?;
            }
            if matches!(self.commit, Commit::Took | Commit::Lost) {
                std::fs::remove_file(&staged).map_err(failed)?;
            }
        }
        say_staged(&call, out).await
    }
}

/// An eager pull fetches a layer that a lazy pull staged, into the staging
/// it shares with it, and the commit of a lazy layer that has a file too
/// takes the file meanwhile (links it into the store, then its staged name
/// goes): the session counts on the store's object, and the fetcher did not
/// lie.  A file that is gone and that the store does not have is still the
/// fetcher's lie.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_a_lazy_commit_took_meanwhile_is_the_store_s() {
    let body = b"shared with a lazy layer".to_vec();
    let key = velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, &body);
    let (desc, mut toc) = layer_and_toc();
    let mut entry = velarx_storage::TocEntry::new("shared", velarx_storage::TocEntryType::Reg);
    entry.size = body.len() as u64;
    entry.fsverity = velarx_storage::to_toc(&key);
    toc.entries.push(entry);
    for commit in [Commit::Took, Commit::Linking, Commit::Lost] {
        let root = tempfile::tempdir().unwrap();
        let fetcher = Arc::new(CommittedMeanwhile {
            body: body.clone(),
            store: root.path().join("objects"),
            commit,
        });
        let (staged, _keep) =
            walk_of(vec![("first", fetcher)], Arc::new(Stages), root.path()).await;
        let (session, sink) = eager(root.path());
        let layer = staged.open_layer(&desc).await.unwrap();
        let walked = staged
            .fetch_files(
                &layer,
                &desc,
                (&toc, &toc_z(&toc)),
                (vec![key.clone()], &Reuses::default()),
                (&sink, &Arc::new(tokio::sync::Semaphore::new(2))),
                &|_| {},
            )
            .await;
        match commit {
            Commit::Took | Commit::Linking => {
                walked.unwrap();
                // (nothing of the staging is the session's: the store has it)
                assert!(!session.has_staged(&key));
                assert!(session.holds(&key, body.len() as u64).unwrap());
                assert!(session.commit(None).unwrap().is_empty());
            }
            Commit::Nothing => unreachable!("not of this test"),
            Commit::Lost => {
                let e = walked.unwrap_err().to_string();
                assert!(e.contains("first") && e.contains(&key), "{e}");
                assert!(!session.has_staged(&key));
            }
        }
    }
}

/// A store whose files a pull counts on none of: the one that is pulled
/// again because a file it counted on was gone.
struct CountsNone(velarx_storage::FileStore);

impl crate::pull::session::Held for CountsNone {
    fn holds(&self, _key: &str, _size: u64) -> std::io::Result<bool> {
        Ok(false)
    }

    fn counts(&self) -> bool {
        false
    }

    fn open(&self, key: &str) -> Option<velarx_storage::ChunkFile> {
        crate::pull::session::Held::open(&self.0, key)
    }

    fn others(&self) -> bool {
        true
    }

    fn sync(&self) -> velarx_base::sync::SyncMode {
        crate::pull::session::Held::sync(&self.0)
    }
}

/// The copy such a pull makes of a staged file is checked as it is made:
/// other bytes than the name says fail the pull naming the fetcher and the
/// file, and nothing is staged.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_copied_from_a_staging_with_wrong_bytes_fails_the_pull_naming_the_fetcher() {
    let key = velarx_storage::fsverity_digest_of(
        velarx_types::digest::Algorithm::Sha256,
        b"what the table says",
    );
    let (desc, mut toc) = layer_and_toc();
    let mut entry = velarx_storage::TocEntry::new("shared", velarx_storage::TocEntryType::Reg);
    entry.size = b"what the table says".len() as u64;
    entry.fsverity = velarx_storage::to_toc(&key);
    toc.entries.push(entry);
    let root = tempfile::tempdir().unwrap();
    let fetcher = Arc::new(CommittedMeanwhile {
        body: b"what the fetcher wrote".to_vec(),
        store: root.path().join("objects"),
        commit: Commit::Nothing,
    });
    let (staged, _keep) = walk_of(vec![("first", fetcher)], Arc::new(Stages), root.path()).await;
    let store = velarx_storage::FileStore::new(root.path().join("objects")).unwrap();
    let session =
        crate::pull::session::Session::create(root.path(), Arc::new(CountsNone(store))).unwrap();
    let sink: Arc<Session> = session.clone();
    let layer = staged.open_layer(&desc).await.unwrap();
    let walked = staged
        .fetch_files(
            &layer,
            &desc,
            (&toc, &toc_z(&toc)),
            (vec![key.clone()], &Reuses::default()),
            (&sink, &Arc::new(tokio::sync::Semaphore::new(2))),
            &|_| {},
        )
        .await;
    let e = walked.unwrap_err().to_string();
    assert!(e.contains("first") && e.contains(&key), "{e}");
    assert!(!session.has_staged(&key));
}
