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
    let (staged, keep) = walk_of(vec![("first", before)], Arc::new(Stages), root).await;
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
            .map_err(|_| FetcherError::failed("gone"))
    }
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
