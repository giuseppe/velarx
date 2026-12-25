// SPDX-License-Identifier: Apache-2.0
//! The walk of the list for the files of a layer.

use super::*;

/// A fetcher that stops (its thread is stuck) and sends not even a beat.
struct Wedged;

#[async_trait]
impl StagingFetcher for Wedged {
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
        // (the thread of this call does not return to the runtime)
        std::thread::sleep(std::time::Duration::from_secs(3));
        stage_all(layer, &call, out, false).await
    }
}

/// A fetcher that says nothing for its idle time is that party failed,
/// as transient: the next fetcher stages the file.
#[tokio::test(flavor = "multi_thread")]
async fn a_fetcher_that_stays_silent_is_left_for_the_next_fetcher() {
    let root = tempfile::tempdir().unwrap();
    let (staged, _keep) = walk_idle(
        vec![("wedged", Arc::new(Wedged))],
        Arc::new(Stages),
        root.path(),
        std::time::Duration::from_millis(400),
    )
    .await;
    let (desc, toc) = layer_and_toc();
    staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &toc_z(&toc)),
            vec![key_of(1)],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .unwrap();
}

/// A connection to `f` through a relay that passes nothing more, either
/// way, once `mute` is set: a fetcher that takes calls and never answers.
fn muted(f: &LocalFetcher, mute: Arc<AtomicBool>) -> FetchConn {
    use std::io::{Read, Write};
    let theirs = f.connect().unwrap();
    let (ours, relay) = std::os::unix::net::UnixStream::pair().unwrap();
    for (mut from, mut to) in [
        (relay.try_clone().unwrap(), theirs.try_clone().unwrap()),
        (theirs, relay),
    ] {
        let mute = mute.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = from.read(&mut buf) {
                if !mute.load(Ordering::SeqCst) && to.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        });
    }
    FetchConn::new(ours).unwrap()
}

/// A fetcher that never answers is left out of the pull when it opens.
#[tokio::test]
async fn a_fetcher_that_never_answers_is_left_out() {
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let registry = LocalFetcher::start(Arc::new(Stages), Limits::default()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let link = Link {
        name: "peers".into(),
        conn: FetchConn::new(ours).unwrap(),
        idle: std::time::Duration::from_millis(200),
    };
    let staged = StagedFetch::open(
        (
            vec![link],
            Some((
                FetchConn::new(registry.connect().unwrap()).unwrap(),
                TEST_IDLE,
            )),
            Vec::new(),
        ),
        root.path(),
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap();
    assert_eq!(staged.sources(), ["registry"]);
}

/// A fetcher that stops answering in a pull is waited for once, for its
/// idle time: the walks after it leave it out, and a probe does not wait
/// for the reply it still owes.
#[tokio::test(flavor = "multi_thread")]
async fn a_fetcher_that_stops_answering_is_waited_for_once() {
    let idle = std::time::Duration::from_millis(300);
    let peers = LocalFetcher::start(Arc::new(Stages), Limits::default()).unwrap();
    let registry = LocalFetcher::start(Arc::new(Stages), Limits::default()).unwrap();
    let mute = Arc::new(AtomicBool::new(false));
    let root = tempfile::tempdir().unwrap();
    let link = Link {
        name: "peers".into(),
        conn: muted(&peers, mute.clone()),
        idle,
    };
    let staged = StagedFetch::open(
        (
            vec![link],
            Some((
                FetchConn::new(registry.connect().unwrap()).unwrap(),
                TEST_IDLE,
            )),
            Vec::new(),
        ),
        root.path(),
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap();
    assert_eq!(staged.sources(), ["peers", "registry"]);
    mute.store(true, Ordering::SeqCst);
    let (desc, toc) = layer_and_toc();
    for (n, most) in [(1, None), (2, Some(idle))] {
        let started = std::time::Instant::now();
        staged
            .stage_files(
                "stem",
                &desc,
                (&toc, &toc_z(&toc)),
                vec![key_of(n)],
                (Urgency::OnDemand, &|_| {}, &nothing_committed()),
            )
            .await
            .unwrap();
        if let Some(most) = most {
            assert!(started.elapsed() < most, "{:?}", started.elapsed());
        }
    }
    let probed = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        staged.probe_all(&[0], false, Parts::All),
    )
    .await;
    assert!(probed.is_ok(), "the probe waits for the silent fetcher");
}

/// A fetcher after the origin, the last of the list, that cannot take
/// a layer is left out: the origin brings the files.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_fetcher_that_fails_a_layer_is_left_out() {
    let after = LocalFetcher::start(Arc::new(Stages), Limits::default()).unwrap();
    let registry = LocalFetcher::start(Arc::new(Stages), Limits::default()).unwrap();
    let mute = Arc::new(AtomicBool::new(false));
    let root = tempfile::tempdir().unwrap();
    let link = Link {
        name: "after".into(),
        conn: muted(&after, mute.clone()),
        idle: std::time::Duration::from_millis(200),
    };
    let staged = StagedFetch::open(
        (
            Vec::new(),
            Some((
                FetchConn::new(registry.connect().unwrap()).unwrap(),
                TEST_IDLE,
            )),
            vec![link],
        ),
        root.path(),
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap();
    assert_eq!(staged.sources(), ["registry", "after"]);
    mute.store(true, Ordering::SeqCst);
    let (desc, toc) = layer_and_toc();
    staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &toc_z(&toc)),
            vec![key_of(1)],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .unwrap();
}

/// A fetcher whose fetch ends with a `failed` event of its class, or,
/// with none, is refused as a request.
struct Fails(Option<FailureClass>);

#[async_trait]
impl StagingFetcher for Fails {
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
        let Some(class) = self.0 else {
            return Err(FetcherError::InvalidArgument {
                reason: "no such request".into(),
            });
        };
        let failure = Failure {
            class,
            reason: "it broke".into(),
        };
        out.send(Event::failed(
            (0..call.objects.len() as u32).collect(),
            failure,
        ))
        .await
        .map_err(|_| FetcherError::failed("gone"))
    }
}

/// The error of staging one file of a layer from the fetchers `before`
/// the registry, the registry `end` and the ones `after` it.
async fn failed_walk(
    before: Vec<(&str, Arc<dyn StagingFetcher>)>,
    end: Option<Arc<dyn StagingFetcher>>,
    after: Vec<(&str, Arc<dyn StagingFetcher>)>,
) -> Option<String> {
    let root = tempfile::tempdir().unwrap();
    let mut keep = Vec::new();
    let mut links = |of: Vec<(&str, Arc<dyn StagingFetcher>)>| {
        of.into_iter()
            .map(|(name, api)| {
                let f = LocalFetcher::start(api, Limits::default()).unwrap();
                let link = Link {
                    name: name.into(),
                    conn: FetchConn::new(f.connect().unwrap()).unwrap(),
                    idle: TEST_IDLE,
                };
                keep.push(f);
                link
            })
            .collect::<Vec<_>>()
    };
    let (before, after) = (links(before), links(after));
    let registry = end.map(|api| {
        let f = LocalFetcher::start(api, Limits::default()).unwrap();
        let conn = FetchConn::new(f.connect().unwrap()).unwrap();
        keep.push(f);
        (conn, TEST_IDLE)
    });
    let staged = StagedFetch::open(
        (before, registry, after),
        root.path(),
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap();
    let (desc, toc) = layer_and_toc();
    staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &toc_z(&toc)),
            vec![key_of(1)],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .err()
        .map(|e| e.to_string())
}

/// The registry fetcher is the origin wherever it is in the list: its
/// failure fails the pull, the sources after it are not asked.
#[tokio::test(flavor = "multi_thread")]
async fn the_failure_of_the_registry_fails_the_pull_before_a_source() {
    let failed = failed_walk(
        Vec::new(),
        Some(Arc::new(Fails(Some(FailureClass::Failed)))),
        vec![("after", Arc::new(Stages))],
    )
    .await;
    assert!(failed.unwrap().contains("it broke"));
}

/// A request the registry fetcher refuses is wrong for every fetcher:
/// the sources after it are not asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_the_registry_refuses_fails_the_pull_before_a_source() {
    let failed = failed_walk(
        Vec::new(),
        Some(Arc::new(Fails(None))),
        vec![("after", Arc::new(Stages))],
    )
    .await;
    assert!(failed.unwrap().contains("no such request"));
}

/// With no registry fetcher, the failure of the last source is the
/// failure of the pull, under its own name.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_source_fails_the_pull_when_there_is_no_registry() {
    let failed = failed_walk(
        vec![("peers", Arc::new(Fails(Some(FailureClass::Failed))))],
        None,
        Vec::new(),
    )
    .await;
    let failed = failed.unwrap();
    assert!(
        failed.contains("it broke") && failed.contains("peers"),
        "{failed}"
    );
}

/// A layer whose staging was removed (committed) and is fetched again is
/// told again: the files go into the new staging, not the removed one.
#[tokio::test(flavor = "multi_thread")]
async fn a_staging_made_again_is_told_again() {
    let registry = LocalFetcher::start(Arc::new(Stages), Limits::default()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let staged = StagedFetch::open(
        (
            Vec::new(),
            Some((
                FetchConn::new(registry.connect().unwrap()).unwrap(),
                TEST_IDLE,
            )),
            Vec::new(),
        ),
        root.path(),
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap();
    let desc: OciDescriptor = serde_json::from_str(
        r#"{"mediaType":"application/vnd.oci.image.layer.v1.tar+zstd","digest":"sha256:5555555555555555555555555555555555555555555555555555555555555555","size":1}"#,
    )
    .unwrap();
    let toc = Toc {
        version: 1,
        entries: Vec::new(),
        tar_split_digest: None,
    };
    let dir = root.path().join(LAYERS).join("stem");
    let (first, second) = (key_of(1), key_of(2));
    for name in [first.as_str(), second.as_str()] {
        staged
            .stage_files(
                "stem",
                &desc,
                (&toc, &toc_z(&toc)),
                vec![name.into()],
                (Urgency::OnDemand, &|_| {}, &nothing_committed()),
            )
            .await
            .unwrap();
        assert!(
            dir.join(crate::stager::staged_rel(name).unwrap()).exists(),
            "{name} is in the staging of now"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// A layer told ahead of its fetches is known to the fetchers with its
/// staging, and its first fetch stages into that staging.
#[tokio::test(flavor = "multi_thread")]
async fn a_layer_told_ahead_is_fetched_into_the_staging_it_was_told() {
    let registry = LocalFetcher::start(Arc::new(Stages), Limits::default()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let staged = StagedFetch::open(
        (
            Vec::new(),
            Some((
                FetchConn::new(registry.connect().unwrap()).unwrap(),
                TEST_IDLE,
            )),
            Vec::new(),
        ),
        root.path(),
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap();
    let (desc, toc) = layer_and_toc();
    let sent = toc_z(&toc);
    staged.tell_layer("stem", &desc, &sent).await.unwrap();
    let dir = root.path().join(LAYERS).join("stem");
    let made = std::fs::metadata(&dir).unwrap();
    let told = staged.told.lock().unwrap()[&desc.digest.to_string()].clone();
    assert_eq!(told, [Some((made.dev(), made.ino()))]);
    let name = key_of(1);
    staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &sent),
            vec![name.clone()],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .unwrap();
    assert!(dir.join(crate::stager::staged_rel(&name).unwrap()).exists());
}

/// Each fetch of files of a lazy layer costs what the files cost, not
/// what the table of the layer does: a completion asks for a layer of
/// many files in many groups (250 groups of a table of 20,000 entries
/// took 24 s when each walked it, debug build).
#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_of_a_lazy_layer_does_not_walk_its_table() {
    let registry = LocalFetcher::start(Arc::new(Stages), Limits::default()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let staged = StagedFetch::open(
        (
            Vec::new(),
            Some((
                FetchConn::new(registry.connect().unwrap()).unwrap(),
                TEST_IDLE,
            )),
            Vec::new(),
        ),
        root.path(),
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap();
    let (desc, _) = layer_and_toc();
    let entries: Vec<serde_json::Value> = (0..20_000)
        .map(|i| {
            serde_json::json!({
                "name": format!("f{i}"),
                "type": "reg",
                "size": 10,
                "fsverity": format!("sha256-12:{i:064x}"),
            })
        })
        .collect();
    let toc: Toc =
        serde_json::from_value(serde_json::json!({"version": 1, "entries": entries})).unwrap();
    let sent = toc_z(&toc);
    let started = std::time::Instant::now();
    for n in 0..250 {
        staged
            .stage_files(
                "stem",
                &desc,
                (&toc, &sent),
                vec![key_of(n)],
                (Urgency::OnDemand, &|_| {}, &nothing_committed()),
            )
            .await
            .unwrap();
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

/// A fetcher that is gone is left out (its breaker), and the next one
/// answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_fetcher_that_is_gone_is_skipped() {
    let peers = local(&[0], false);
    let registry = local(&[0], false);
    let staged = pull(&[("peers", &peers)], &registry).await;
    drop(peers);
    let got = staged.probe_all(&[0], false, Parts::All).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0.toc, TocSource::Unpack);
}

/// A fetcher that failed is left out of that call only: the next call
/// of the same walker asks it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_fetcher_that_failed_is_asked_again_by_the_next_call() {
    let root = tempfile::tempdir().unwrap();
    let flaky = Arc::new(Flaky::default());
    let (staged, _keep) = walk_of(
        vec![("peers", flaky.clone())],
        Arc::new(Stages),
        root.path(),
    )
    .await;
    let (desc, toc) = layer_and_toc();
    for n in 1..=2 {
        staged
            .stage_files(
                "stem",
                &desc,
                (&toc, &toc_z(&toc)),
                vec![key_of(n)],
                (Urgency::OnDemand, &|_| {}, &nothing_committed()),
            )
            .await
            .unwrap();
    }
    assert_eq!(flaky.0.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// The file of an fs-verity key is the one the kernel measures to be
/// that digest; what the kernel does not measure is left to the commit
/// (which reads it once), and a measure of another digest is refused.
#[test]
fn a_staged_file_of_an_fsverity_key_is_accepted_only_by_its_measure() {
    let euid = || rustix::process::geteuid().as_raw();
    let alg = velarx_types::digest::Algorithm::Sha256;
    let object = |body: &[u8]| velarx_storage::fsverity_digest_of(alg, body);
    let key = Digest::parse_key(&object(b"measured bytes")).unwrap();
    assert!(is_named_by(&key, Some(&object(b"measured bytes"))));
    assert!(!is_named_by(&key, Some(&object(b"other bytes"))));
    assert!(is_named_by(&key, None));
    // (the file of a plain directory is not measured, nor read here)
    let dir = tempfile::tempdir().unwrap();
    let root = File::open(dir.path()).unwrap();
    let rel = staged_rel(&key.to_string()).unwrap();
    std::fs::create_dir_all(dir.path().join(&rel).parent().unwrap()).unwrap();
    std::fs::write(dir.path().join(&rel), b"other bytes").unwrap();
    check_staged(&root, &key.to_string(), (false, euid())).unwrap();
    assert!(dir.path().join(&rel).exists());
    // (the mode is the commit's to make: it may enable fs-verity first,
    // which needs write permission)
    assert_eq!(
        std::fs::metadata(dir.path().join(&rel)).unwrap().mode() & 0o222,
        0o200
    );
    // (where the store has fs-verity every fetcher seals what it
    // stages: an unsealed file is not what the fetcher says, and loses
    // its name)
    assert!(matches!(
        check_staged(&root, &key.to_string(), (true, euid())),
        Err(ImageError::Contradicted(_))
    ));
    assert!(!dir.path().join(&rel).exists());
    // (a file of another user is not what a fetcher of the engine made)
    std::fs::write(dir.path().join(&rel), b"other bytes").unwrap();
    assert!(matches!(
        check_staged(&root, &key.to_string(), (false, euid() + 1)),
        Err(ImageError::Layer(_))
    ));
}

/// A fetcher that does not know the layer any more (it was told, and
/// lost it) refuses the request: that is the engine's state, not the
/// request's fault; the walk goes on to the registry fetcher, and the
/// fetcher is told again.
#[tokio::test(flavor = "multi_thread")]
async fn a_fetcher_that_lost_the_layer_does_not_end_the_walk() {
    let root = tempfile::tempdir().unwrap();
    let (staged, _keep) = walk_of(
        vec![("peers", Arc::new(Stages))],
        Arc::new(Stages),
        root.path(),
    )
    .await;
    let (desc, toc) = layer_and_toc();
    let layer = desc.digest.to_string();
    staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &toc_z(&toc)),
            vec![key_of(1)],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .unwrap();
    staged.fetchers[0]
        .control
        .lock()
        .await
        .forget(&layer)
        .await
        .unwrap();
    staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &toc_z(&toc)),
            vec![key_of(2)],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .unwrap();
    // (told again by the next call)
    staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &toc_z(&toc)),
            vec![key_of(4)],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .unwrap();
    let told = staged.told.lock().unwrap();
    assert!(told[&layer][0].is_some(), "the fetcher was told again");
}

/// A fetcher that sends some bytes of the first file it is asked for
/// and fails before it stages it (a peer whose service died).
struct SendsAndDies;

#[async_trait]
impl StagingFetcher for SendsAndDies {
    fn described(&self) -> Described {
        described_for_tests()
    }

    async fn fetch(
        &self,
        _scope: &Scope,
        _layer: &crate::serve_fetch::LayerScope,
        _call: crate::serve_fetch::FetchCall,
        out: &Out<Event>,
    ) -> Result<(), FetcherError> {
        let sent = Event {
            objects: vec![0],
            bytes: Some(1000),
            ..Event::of(EventKind::Progress)
        };
        out.send(sent)
            .await
            .map_err(|_| FetcherError::failed("gone"))?;
        Err(FetcherError::failed("died"))
    }
}

/// The bytes a fetcher sent of a file it did not stage are thrown away:
/// they are not counted as brought by it (the file came from the next
/// fetcher).
#[tokio::test(flavor = "multi_thread")]
async fn the_bytes_of_a_file_a_fetcher_did_not_stage_are_not_counted() {
    let root = tempfile::tempdir().unwrap();
    let (staged, _keep) = walk_of(
        vec![("peers", Arc::new(SendsAndDies))],
        Arc::new(Stages),
        root.path(),
    )
    .await;
    let (desc, toc) = layer_and_toc();
    let walked = staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &toc_z(&toc)),
            vec![key_of(1)],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .unwrap();
    let peers = walked.sources.iter().find(|s| s.name == "peers").unwrap();
    assert_eq!((peers.bytes, peers.files), (0, 0), "{walked:?}");
}

/// A fetcher whose count of the bytes of the first file it is asked for
/// goes down (a range sent again) before it fails.
struct CountsDownAndDies;

#[async_trait]
impl StagingFetcher for CountsDownAndDies {
    fn described(&self) -> Described {
        described_for_tests()
    }

    async fn fetch(
        &self,
        _scope: &Scope,
        _layer: &crate::serve_fetch::LayerScope,
        _call: crate::serve_fetch::FetchCall,
        out: &Out<Event>,
    ) -> Result<(), FetcherError> {
        for bytes in [1000, 400, 1000] {
            let sent = Event {
                objects: vec![0],
                bytes: Some(bytes),
                ..Event::of(EventKind::Progress)
            };
            out.send(sent)
                .await
                .map_err(|_| FetcherError::failed("gone"))?;
        }
        Err(FetcherError::failed("died"))
    }
}

/// The bytes of a file are the highest count its fetcher told: a count
/// that goes down and up again is not counted twice, and all of it is
/// thrown away when the file is not staged.
#[tokio::test(flavor = "multi_thread")]
async fn a_count_that_goes_down_is_not_counted_twice() {
    let root = tempfile::tempdir().unwrap();
    let (staged, _keep) = walk_of(
        vec![("peers", Arc::new(CountsDownAndDies))],
        Arc::new(Stages),
        root.path(),
    )
    .await;
    let (desc, toc) = layer_and_toc();
    let walked = staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &toc_z(&toc)),
            vec![key_of(1)],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .unwrap();
    let peers = walked.sources.iter().find(|s| s.name == "peers").unwrap();
    assert_eq!((peers.bytes, peers.files), (0, 0), "{walked:?}");
}

/// A fetcher that stages the file it is asked for and tells its bytes with
/// the name (no `progress` event of its own).
struct StagesWithBytes;

#[async_trait]
impl StagingFetcher for StagesWithBytes {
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
        let staged = Event {
            objects: (0..call.objects.len() as u32).collect(),
            bytes: Some(body_of(1).len() as u64),
            ..Event::of(EventKind::Staged)
        };
        out.send(staged)
            .await
            .map_err(|_| FetcherError::failed("gone"))
    }
}

/// The bytes that come with the name of a staged file are counted as the
/// bytes of a `progress` event are: once, for the fetcher that staged it.
#[tokio::test(flavor = "multi_thread")]
async fn the_bytes_that_come_with_the_name_of_a_staged_file_are_counted() {
    let root = tempfile::tempdir().unwrap();
    let (staged, _keep) = walk_of(
        vec![("peers", Arc::new(StagesWithBytes))],
        Arc::new(Stages),
        root.path(),
    )
    .await;
    let (desc, toc) = layer_and_toc();
    let walked = staged
        .stage_files(
            "stem",
            &desc,
            (&toc, &toc_z(&toc)),
            vec![key_of(1)],
            (Urgency::OnDemand, &|_| {}, &nothing_committed()),
        )
        .await
        .unwrap();
    let peers = walked.sources.iter().find(|s| s.name == "peers").unwrap();
    assert_eq!((peers.bytes, peers.files), (5, 1), "{walked:?}");
}

/// A fetcher that stages the files it is asked for, and before it says so
/// the commit of another layer that has them too (the completion of another
/// image) takes them: each is in `store` now, and its staged name is gone.
struct TakenMeanwhile(std::path::PathBuf);

#[async_trait]
impl StagingFetcher for TakenMeanwhile {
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
        for name in &call.objects {
            let rel = staged_rel(name).unwrap();
            rustix::fs::renameat(
                &layer.staging,
                rel.as_str(),
                rustix::fs::CWD,
                self.0.join(name),
            )
            .map_err(|e| FetcherError::failed(e.to_string()))?;
        }
        say_staged(&call, out).await
    }
}

/// A lazy pull's file that a commit took from the staging after the fetcher
/// staged it is in the store: the walk takes it as staged, and the fetcher
/// did not lie.  A file that is gone, which the store does not have, is
/// still the fetcher's lie.
#[tokio::test]
async fn a_file_a_commit_took_meanwhile_is_no_lie() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join("store");
    std::fs::create_dir(&store).unwrap();
    let (staged, _keep) = walk_of(
        Vec::new(),
        Arc::new(TakenMeanwhile(store.clone())),
        root.path(),
    )
    .await;
    let (desc, toc) = layer_and_toc();
    let walk = |committed: Committed| {
        let (staged, desc, toc) = (staged.clone(), desc.clone(), toc.clone());
        async move {
            staged
                .stage_files(
                    "stem",
                    &desc,
                    (&toc, &toc_z(&toc)),
                    vec![key_of(1), key_of(2)],
                    (Urgency::OnDemand, &|_| {}, &committed),
                )
                .await
        }
    };
    let err = walk(nothing_committed()).await.unwrap_err().to_string();
    assert!(
        err.contains("it staged") && err.contains(&key_of(1)),
        "{err}"
    );
    for n in [1, 2] {
        let _ = std::fs::remove_file(store.join(key_of(n)));
    }
    let held = store.clone();
    walk(Arc::new(move |key: &str| held.join(key).is_file()))
        .await
        .unwrap();
    for n in [1, 2] {
        assert_eq!(std::fs::read(store.join(key_of(n))).unwrap(), body_of(n));
    }
}
