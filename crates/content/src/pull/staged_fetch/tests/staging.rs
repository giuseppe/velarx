// SPDX-License-Identifier: Apache-2.0
//! The staging of a layer, the sweep, and the files an unpack hands over.

use super::*;

/// The staging of a layer that no process leases goes with a sweep,
/// unless a live pull pins the layer: a lazy pull stages the files its
/// image holds before the layer is published.
#[test]
fn a_staging_a_live_pull_pins_is_not_swept() {
    let tmp = tempfile::tempdir().unwrap();
    let key = velarx_types::LayerKey::Toc(format!("sha256:{}", "a".repeat(64)).parse().unwrap());
    std::fs::create_dir_all(tmp.path().join(LAYERS).join(key.file_stem()).join("files")).unwrap();
    let hold = crate::pull::holds::Hold::create(tmp.path(), "pull-1").unwrap();
    hold.pin(crate::pull::holds::LAYER, [key]).unwrap();
    assert_eq!(sweep(tmp.path()).unwrap(), 0);
    drop(hold);
    assert_eq!(sweep(tmp.path()).unwrap(), 1);
    assert!(!tmp.path().join(LAYERS).join(key.file_stem()).exists());
}

/// The steps of the sweep and of a puller's lease, in the order they are
/// taken, are a run of the programs of `velarx-lock-core` (the ones the
/// Lean proofs are about): the record is replayed through `step`.
#[test]
fn the_steps_of_the_lease_and_the_sweep_are_those_of_the_programs() {
    use velarx_lock_core::lease::Pc;
    use velarx_lock_core::trace::{replay, start_record, take_record, Lease};
    let tmp = tempfile::tempdir().unwrap();
    let key = velarx_types::LayerKey::Toc(format!("sha256:{}", "a".repeat(64)).parse().unwrap());
    let layers = tmp.path().join(LAYERS).join(key.file_stem());
    let replayed = |start, record: Vec<_>| replay::<Lease>(start, &record).unwrap().pc;
    let staging = crate::pull::staged::Staging::new(tmp.path());

    // a puller leases the layer and stages it
    start_record();
    let lease = staging.lease_layer(&key).unwrap();
    assert_eq!(replayed(Pc::PullerStart, take_record()), Pc::PullerLeased);

    // the sweep finds it leased: it does not wait, and removes nothing
    std::fs::create_dir_all(layers.join("files")).unwrap();
    start_record();
    assert_eq!(sweep(tmp.path()).unwrap(), 0);
    assert_eq!(replayed(Pc::SweeperStart, take_record()), Pc::Done);
    assert!(layers.exists());
    // (the puller lets go of the lease when it is done with the staging)
    start_record();
    drop(lease);
    assert_eq!(replayed(Pc::PullerRelease, take_record()), Pc::Done);

    // a pull pins it: the sweep lets go of the lease and leaves it
    let hold = crate::pull::holds::Hold::create(tmp.path(), "pull-1").unwrap();
    hold.pin(crate::pull::holds::LAYER, [key]).unwrap();
    start_record();
    assert_eq!(sweep(tmp.path()).unwrap(), 0);
    assert_eq!(replayed(Pc::SweeperStart, take_record()), Pc::Done);
    drop(hold);

    // nothing leases or pins it: the sweep takes the lease, removes the
    // staging and lets go
    start_record();
    assert_eq!(sweep(tmp.path()).unwrap(), 1);
    assert_eq!(replayed(Pc::SweeperStart, take_record()), Pc::Done);
    assert!(!layers.exists());
}

/// A fetcher that unpacks a layer of an empty table of contents and hands
/// over the descriptors `give` makes, and says that the descriptors of
/// its message are the positions `at`.
struct Hands {
    give: fn() -> Vec<OwnedFd>,
    at: Vec<u32>,
}

#[async_trait]
impl StagingFetcher for Hands {
    fn described(&self) -> Described {
        Described {
            name: "hands".into(),
            capabilities: Vec::new(),
            max_objects: 8,
        }
    }

    async fn unpack(
        &self,
        _scope: &Scope,
        layer: &crate::serve_fetch::LayerScope,
        _call: crate::serve_fetch::UnpackCall,
        out: &Out<Event>,
    ) -> Result<(), FetcherError> {
        let event = Event {
            files: Some(self.at.clone()),
            ..Event::of(EventKind::Staged)
        };
        out.send_with(event, (self.give)())
            .await
            .map_err(|_| FetcherError::failed("gone"))?;
        let toc = Toc {
            version: 1,
            entries: Vec::new(),
            tar_split_digest: None,
        };
        crate::unpack::put_claim(&layer.staging, &toc, b"split")
            .map_err(|e| FetcherError::failed(e.to_string()))
    }
}

/// An intake into the session of a new store, of the layer of
/// [`layer_and_toc`], and its staging.
async fn intake_of(
    staged: &StagedFetch,
    root: &Path,
) -> (Intake, Arc<LayerStaging>, OciDescriptor) {
    let store = Arc::new(velarx_storage::FileStore::new(root.join("files")).unwrap());
    let session = crate::pull::session::Session::create(&root.join("session"), store).unwrap();
    let intake = Intake::new(session, velarx_types::digest::Algorithm::Sha256, 2);
    let (desc, _) = layer_and_toc();
    let staging = staged
        .open_layer_as(velarx_types::LayerKey::Whole(desc.digest))
        .await
        .unwrap();
    (intake, staging, desc)
}

/// Pullers that lease one layer while the sweep of the staging runs: none
/// fails, and the lease is never held by two (the sweep took a lease
/// that was not made yet for a free one, and removed the directory of the
/// puller that made it right then).
#[test]
fn a_sweep_does_not_take_a_staging_from_a_puller_that_leases_it() {
    let root = tempfile::tempdir().unwrap();
    let area = crate::pull::staged::Staging::new(root.path());
    let key = velarx_types::LayerKey::Whole(layer_and_toc().0.digest);
    let holders = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let sweeper = {
        let (root, stop) = (root.path().to_path_buf(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                // (the layer is a directory of `layers/` too)
                let _ = std::fs::create_dir_all(root.join("layers"));
                sweep(&root).unwrap();
            }
        })
    };
    let pullers: Vec<_> = (0..3)
        .map(|_| {
            let (area, holders) = (area.clone(), holders.clone());
            std::thread::spawn(move || {
                for _ in 0..10000 {
                    let lease = area.lease_layer(&key).unwrap();
                    assert_eq!(holders.fetch_add(1, Ordering::SeqCst), 0);
                    // (the staging it works in is there)
                    assert!(area.layer_dir(&key).is_dir());
                    holders.fetch_sub(1, Ordering::SeqCst);
                    drop(lease);
                }
            })
        })
        .collect();
    for p in pullers {
        p.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    sweeper.join().unwrap();
}

/// A pull that is cancelled lets go of its lease while a thread of its
/// still holds the staging of a layer: the lease is held until the
/// thread drops the staging, which is removed first, so that the pull
/// that takes the lease next does not have its staging removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_staging_a_thread_outlives_keeps_its_lease_until_it_is_removed() {
    let root = tempfile::tempdir().unwrap();
    let hands = Hands {
        give: Vec::new,
        at: vec![],
    };
    let (staged, _keep) = walk_of(vec![], Arc::new(hands), root.path()).await;
    let area = crate::pull::staged::Staging::new(root.path());
    let key = velarx_types::LayerKey::Whole(layer_and_toc().0.digest);
    let lease = Arc::new(LayerLease::new(
        area.clone(),
        key,
        area.lease_layer(&key).unwrap(),
    ));
    staged.leased(std::slice::from_ref(&lease));
    let staging = staged.open_layer_as(key).await.unwrap();
    let path = staging.path();
    assert!(path.is_dir());
    // (the cancelled pull lets go of its own: a thread holds the rest)
    drop(lease);
    let (late, drop_it) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        drop_it.recv().unwrap();
        drop(staging);
    });
    let busy = rustix::fs::flock(
        std::fs::File::open(area.layer_dir(&key).join("lease")).unwrap(),
        FlockOperation::NonBlockingLockExclusive,
    );
    assert_eq!(busy, Err(rustix::io::Errno::WOULDBLOCK));
    assert!(path.is_dir());
    late.send(()).unwrap();
    thread.join().unwrap();
    // (the next pull of the layer takes the lease: nothing is left)
    let _next = area.lease_layer(&key).unwrap();
    assert!(!path.exists());
}

/// The files an unpack hands over in its replies are taken in by the
/// intake, each known by the digest of its content, and the claim is read
/// from the staging once the last reply says the names are given.
#[tokio::test(flavor = "multi_thread")]
async fn the_files_an_unpack_hands_over_are_taken_in() {
    let root = tempfile::tempdir().unwrap();
    let hands = Hands {
        give: || vec![in_memory(b"one"), in_memory(b"two")],
        at: vec![0, 1],
    };
    let (staged, _keep) = walk_of(vec![], Arc::new(hands), root.path()).await;
    let (intake, staging, desc) = intake_of(&staged, root.path()).await;
    let whole = staged
        .fetch_whole(&staging, &desc, &|_| {}, &intake)
        .await
        .unwrap();
    assert_eq!(whole.tarsplit, b"split");
    let taken = intake.finish().await.unwrap();
    let mut keys: Vec<_> = taken.keys().cloned().collect();
    keys.sort();
    let mut want: Vec<_> = [&b"one"[..], b"two"]
        .iter()
        .map(|b| Digest::of(velarx_types::digest::Algorithm::Sha256, b).to_string())
        .collect();
    want.sort();
    assert_eq!(keys, want);
}

/// A reply that names a descriptor it does not carry is a fetcher that
/// broke the protocol: the layer is not unpacked.
#[tokio::test(flavor = "multi_thread")]
async fn a_reply_that_names_a_descriptor_it_lacks_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let hands = Hands {
        give: || vec![in_memory(b"one")],
        at: vec![0, 1],
    };
    let (staged, _keep) = walk_of(vec![], Arc::new(hands), root.path()).await;
    let (intake, staging, desc) = intake_of(&staged, root.path()).await;
    let e = staged
        .fetch_whole(&staging, &desc, &|_| {}, &intake)
        .await
        .err()
        .expect("a refusal");
    assert!(e.to_string().contains("descriptor"), "{e}");
}

/// A descriptor that is not a regular file open for reading (a pipe, whose
/// read would wait forever, a descriptor of `O_PATH`, a write-only one) is
/// a fetcher that broke the protocol: nothing of it is read, and the layer
/// is not unpacked.
#[tokio::test(flavor = "multi_thread")]
async fn a_descriptor_that_is_not_a_readable_regular_file_is_refused() {
    let pipe: fn() -> Vec<OwnedFd> = || {
        let (read, write) = rustix::pipe::pipe().unwrap();
        // (the end that writes stays open: a read would wait)
        std::mem::forget(write);
        vec![read]
    };
    let path: fn() -> Vec<OwnedFd> = || {
        let fd = in_memory(b"one");
        let proc = velarx_sys::fd::proc_path(&fd);
        vec![rustix::fs::open(&proc, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap()]
    };
    let write_only: fn() -> Vec<OwnedFd> = || {
        let fd = in_memory(b"one");
        let proc = velarx_sys::fd::proc_path(&fd);
        vec![rustix::fs::open(&proc, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty()).unwrap()]
    };
    for give in [pipe, path, write_only] {
        let root = tempfile::tempdir().unwrap();
        let hands = Hands { give, at: vec![0] };
        let (staged, _keep) = walk_of(vec![], Arc::new(hands), root.path()).await;
        let (intake, staging, desc) = intake_of(&staged, root.path()).await;
        let e = staged
            .fetch_whole(&staging, &desc, &|_| {}, &intake)
            .await
            .err()
            .expect("a refusal");
        assert!(
            e.to_string()
                .contains("not a regular file open for reading"),
            "{e}"
        );
        assert!(intake.finish().await.unwrap().is_empty());
    }
}
