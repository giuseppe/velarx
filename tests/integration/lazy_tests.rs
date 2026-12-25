// SPDX-License-Identifier: Apache-2.0
//! Lazy pulls: metadata only, in the staging area and not in the store, files
//! on demand through the planner into its pool, and a completion that proves
//! each layer against the diff id and commits it to the store when it is
//! complete, the image with the last.

use crate::common::*;
use std::io::Read;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use velarx_content::layer::reproduce::StoredLayer;
use velarx_fuse::LazyFileFetcher;

fn data_of(name: &str) -> Vec<u8> {
    sample()
        .into_iter()
        .find_map(|i| match i {
            Item::File { name: n, data, .. } if n == name => Some(data),
            _ => None,
        })
        .unwrap()
}

fn lazy_requests(e: &Env) -> usize {
    e.reg.requests.load(Ordering::SeqCst)
}

async fn lazy_env() -> (Env, velarx_db::LayerKey, Built) {
    // (the requests are counted: no window fetched behind the reads)
    let e = env_with(velarx_config::PullConfig {
        lazy_window_files: 0,
        ..Default::default()
    })
    .await;
    let layer = build_chunked(&sample());
    e.publish(&[&layer], &[ZSTD]);
    (e, layer.key(), layer)
}

/// The staged layer, as the staging area has it.
fn staged(e: &Env, key: &velarx_db::LayerKey) -> velarx_content::pull::staged::StagedLayer {
    e.area().layer(key).unwrap().expect("the layer is staged")
}

#[tokio::test]
async fn test_lazy_pull_stages_metadata_and_fetches_files_on_demand() {
    let (e, layer_digest, layer) = lazy_env().await;
    let result = e.pull_lazy().await.unwrap();
    assert!(result.stats.from("registry").0 < layer.blob.len() as u64 / 2);
    // The store holds only complete layers and images: nothing of the pull
    // is in it, the pull is in the staging area.
    let err = e.service.get(&result.id).await.unwrap_err();
    assert!(matches!(err, velarx_types::ImageError::Pulling(_)), "{err}");
    assert!(e.service.list().await.unwrap().is_empty());
    assert!(e.db.get_layer(&layer_digest).await.is_err());
    assert!(!e.db.has_layer(&layer_digest).await.unwrap());
    let pulls = e.service.pulls().await.unwrap();
    assert_eq!(pulls.len(), 1);
    assert_eq!(pulls[0].id, result.id);
    assert!(pulls[0].names[0].ends_with("/test:latest"));
    let record = staged(&e, &layer_digest).record();
    assert_eq!(record.status, velarx_db::LayerStatus::Lazy);
    assert_eq!(record.diff_id, None);
    // (the tar-split is the completion's)
    assert!(staged(&e, &layer_digest).tarsplit().unwrap().is_empty());
    assert!(!e.store.contains(&vid(b"hello\n")));

    let toc = staged_toc(&staged(&e, &layer_digest));
    assert_eq!(
        toc.get_file_chunks("usr/big").len(),
        100_000usize.div_ceil(16 * 1024)
    );
    assert_eq!(
        toc.find_by_name("etc/link").unwrap().link_name.as_deref(),
        Some("small")
    );

    let before = lazy_requests(&e);
    let file = e
        .service
        .fetch_lazy_file(&vid(b"hello\n"), &layer_digest)
        .await
        .unwrap();
    assert_eq!(read_file(file), b"hello\n");
    assert!(lazy_requests(&e) > before);
    // it is in the staging of its layer, sealed by its name, not in the store
    assert!(e.staged(&layer_digest, &vid(b"hello\n")));
    assert!(!e.store.contains(&vid(b"hello\n")));
    for name in ["usr/big", "usr/holes"] {
        let data = data_of(name);
        let file = e
            .service
            .fetch_lazy_file(&vid(&data), &layer_digest)
            .await
            .unwrap();
        assert_eq!(read_file(file), data, "{name}");
    }
    let before = lazy_requests(&e);
    e.service
        .fetch_lazy_file(&vid(b"hello\n"), &layer_digest)
        .await
        .unwrap();
    assert_eq!(lazy_requests(&e), before);
    assert_eq!(e.staged_leftovers(), 0);
    assert!(e.db.get_layer(&layer_digest).await.is_err());
    assert!(e
        .db
        .get_layer_file_refs(&layer_digest)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn test_unknown_files_and_complete_layers_are_not_fetched() {
    let (e, layer_digest, _) = lazy_env().await;
    e.pull_lazy().await.unwrap();
    assert!(e
        .service
        .fetch_lazy_file(&vid(b"not in the layer"), &layer_digest)
        .await
        .is_err());
    assert!(e
        .service
        .fetch_lazy_file("sha256:short", &layer_digest)
        .await
        .is_err());
    assert!(e
        .service
        .fetch_lazy_file(
            &vid(b"hello\n"),
            &velarx_db::LayerKey::Whole(sha(b"no such layer")),
        )
        .await
        .is_err());
}

#[tokio::test]
async fn test_completion_proves_the_layer_and_commits_it() {
    let (e, layer_digest, layer) = lazy_env().await;
    let result = e.pull_lazy().await.unwrap();
    e.service
        .fetch_lazy_file(&vid(b"hello\n"), &layer_digest)
        .await
        .unwrap();
    let image_ref = format!("{}/test:latest", e.host);
    let stats = e.service.complete_image(&image_ref).await.unwrap();
    assert!(stats.from("registry").1 >= 2);
    assert!(e.service.get(&result.id).await.is_ok());
    assert_eq!(
        e.db.get_layer(&layer_digest).await.unwrap().status,
        velarx_db::LayerStatus::Ready
    );
    for name in ["usr/big", "usr/holes"] {
        assert!(e.store.contains(&vid(&data_of(name))));
    }
    // The staging area has nothing left of it: the files were linked (the
    // same inodes), the pull and its layer are in the store.
    assert!(e.pooled().is_empty(), "{:?}", e.pooled());
    assert!(e.area().pulls().is_empty());
    assert!(e.area().layer_keys().is_empty());
    assert!(e.service.pulls().await.unwrap().is_empty());
    // The EROFS image of the layer is the store's.
    let erofs = velarx_fuse::composefs::layer_image_path(e.store.root(), &layer_digest.file_stem());
    assert!(erofs.is_file());
    // The tar-split rebuilds the stream of the diff id.
    let stored = StoredLayer::load_expecting(
        &e.db,
        &layer_digest,
        Some(layer.diff_id.alg()),
        Some(&layer.diff_id),
    )
    .await
    .unwrap();
    let mut tar = Vec::new();
    stored
        .verified_stream(e.store.clone())
        .unwrap()
        .read_to_end(&mut tar)
        .unwrap();
    assert_eq!(sha(&tar), layer.diff_id);
    let again = e.service.complete_image(&image_ref).await.unwrap();
    assert_eq!(again.from("registry").1, 0);
    assert_eq!(e.staged_leftovers(), 0);
}

/// The chunks of the blob were changed after the lazy pull.
#[tokio::test]
async fn test_completion_refuses_a_blob_that_changed() {
    let (e, layer_digest, layer) = lazy_env().await;
    e.pull_lazy().await.unwrap();
    {
        let mut blobs = e.reg.blobs.lock().unwrap();
        let blob = blobs.get_mut(&sha(&layer.blob).to_string()).unwrap();
        for b in blob.iter_mut().skip(1000).take(64) {
            *b ^= 0x55;
        }
    }
    let image_ref = format!("{}/test:latest", e.host);
    assert!(e.service.complete_image(&image_ref).await.is_err());
    // nothing was committed: the layer is staged, the image is being pulled
    assert!(e.db.get_layer(&layer_digest).await.is_err());
    assert!(matches!(
        e.service.get(&image_ref).await,
        Err(velarx_types::ImageError::Pulling(_))
    ));
    assert!(e.area().layer(&layer_digest).unwrap().is_some());
    assert_eq!(e.staged_leftovers(), 0);
}

/// What the staging area kept of a pull is hashed before it is an image of
/// the store: a configuration changed there is not recorded.
#[tokio::test]
async fn test_a_completion_refuses_a_staged_configuration_that_changed() {
    let (e, _, layer) = lazy_env().await;
    let id = e.pull_lazy().await.unwrap().id;
    let json = e.area().image_dir(&id).join("pull.json");
    let text = std::fs::read_to_string(&json).unwrap();
    let wrong = sha(b"another layer").to_string();
    std::fs::write(&json, text.replace(&layer.diff_id.to_string(), &wrong)).unwrap();
    let image_ref = format!("{}/test:latest", e.host);
    assert!(e.service.complete_image(&image_ref).await.is_err());
    assert!(e.db.list_images().await.unwrap().is_empty());
}

/// A layer of a table of contents is verified by that table and claims no
/// diff id: a configuration that names another one does not stop the
/// completion, and the stream of the layer is what tells when it is read
/// back against that diff id.
#[tokio::test]
async fn test_a_toc_layer_claims_no_diff_id_and_its_stream_is_checked_when_read() {
    let e = env().await;
    let mut layer = build_chunked(&sample());
    let wrong = sha(b"another layer");
    layer.diff_id = wrong;
    e.publish(&[&layer], &[ZSTD]);
    let layer_digest = layer.key();
    e.pull_lazy().await.unwrap();
    let image_ref = format!("{}/test:latest", e.host);
    e.service.complete_image(&image_ref).await.unwrap();
    assert_eq!(e.db.get_layer(&layer_digest).await.unwrap().diff_id, None);
    let stored = StoredLayer::load_expecting(&e.db, &layer_digest, Some(wrong.alg()), Some(&wrong))
        .await
        .unwrap();
    let mut tar = Vec::new();
    let read = stored
        .verified_stream(e.store.clone())
        .unwrap()
        .read_to_end(&mut tar);
    assert_eq!(
        read.unwrap_err().kind(),
        std::io::ErrorKind::InvalidData,
        "the stream is not the diff id of the configuration"
    );
}

#[tokio::test]
async fn test_a_toc_that_lies_about_a_file_is_caught_when_the_file_is_fetched() {
    // a layer of its own: the TOC of a layer digest is parsed once for the
    // process, and the one changed here is not that of the other tests
    let e = env().await;
    let mut items = sample();
    items.push(Item::File {
        name: "etc/lie",
        data: b"a layer of this test".to_vec(),
        chunk: 4096,
    });
    let layer = build_chunked(&items);
    e.publish(&[&layer], &[ZSTD]);
    let layer_digest = layer.key();
    e.pull_lazy().await.unwrap();
    let mut toc = staged_toc(&staged(&e, &layer_digest));
    // (no sha256: nothing checks the file before its fs-verity digest)
    let lie = vid(b"something else");
    for entry in toc.entries.iter_mut().filter(|e| e.name == "etc/small") {
        entry.fsverity = velarx_storage::to_toc(&lie);
        entry.digest = None;
        entry.chunk_digest = None;
    }
    restage_toc(&e, &layer_digest, &toc);
    assert!(e
        .service
        .fetch_lazy_file(&lie, &layer_digest)
        .await
        .is_err());
    assert!(!e.store.contains(&lie));
    assert!(!e.store.contains(&vid(b"hello\n")));
    assert_eq!(e.staged_leftovers(), 0);
}

/// A table of contents without the fs-verity digest of every file is refused,
/// naming the layer and the file: it is not pulled lazily, nor whole.
#[tokio::test]
async fn test_a_lazy_pull_of_a_table_without_file_digests_is_refused() {
    let e = env().await;
    let plain = build_chunked_plain(&sample());
    e.publish(&[&plain], &[ZSTD]);
    let before = e.stored().await;
    let refused = e.pull_lazy().await.unwrap_err().to_string();
    assert!(refused.contains(&sha(&plain.blob).to_string()), "{refused}");
    assert!(refused.contains("no fs-verity digest for `"), "{refused}");
    assert_eq!(e.stored().await, before);
    assert!(e.area().pulls().is_empty());
    assert_eq!(e.staged_leftovers(), 0);
}

/// A lazy pull of an image with a layer that has no table of contents is
/// refused, naming the layer and why, before anything of it exists: no layer
/// is pulled whole instead.
#[tokio::test]
async fn test_a_lazy_pull_of_an_image_with_a_layer_without_a_table_is_refused() {
    let e = env().await;
    let first = build_gzip(&sample());
    let second = build_chunked(&sample()[..2]);
    e.publish(&[&first, &second], &[GZIP, ZSTD]);
    let refused = e.pull_lazy().await;
    let Err(velarx_types::ImageError::NotLazy { image, layers }) = refused else {
        panic!("{refused:?}");
    };
    assert!(image.ends_with("/test:latest"), "{image}");
    assert_eq!(layers.len(), 1, "{layers:?}");
    assert_eq!(
        (
            layers[0].index,
            layers[0].reason.word(),
            layers[0].media_type.as_str()
        ),
        (0, "no_toc", GZIP)
    );
    assert_eq!(
        layers[0].digest,
        Digest::of(velarx_types::digest::Algorithm::Sha256, &first.blob).to_string()
    );
    assert!(e.db.get_layer(&first.key()).await.is_err());
    assert!(e.db.get_layer(&second.key()).await.is_err());
    assert!(e.area().pulls().is_empty());
    assert!(e.area().layer(&second.key()).unwrap().is_none());
    assert_eq!(e.staged_leftovers(), 0);
    assert!(!e.store.contains(&vid(&data_of("usr/big"))));
}

#[tokio::test]
async fn test_a_full_pull_completes_a_lazy_image_and_a_lazy_pull_of_a_full_one_does_nothing() {
    let (e, layer_digest, _) = lazy_env().await;
    let lazy = e.pull_lazy().await.unwrap();
    let full = e.pull().await.unwrap();
    assert_eq!(lazy.id, full.id);
    assert!(e.service.get(&full.id).await.is_ok());
    assert!(e.area().pulls().is_empty());
    assert_eq!(
        e.db.get_layer(&layer_digest).await.unwrap().status,
        velarx_db::LayerStatus::Ready
    );
    let before = lazy_requests(&e);
    e.pull_lazy().await.unwrap();
    assert_eq!(lazy_requests(&e), before, "no blob is requested");
    assert!(e.service.get(&full.id).await.is_ok());
    assert!(e.area().pulls().is_empty());
}

#[tokio::test]
async fn test_concurrent_requests_for_a_file_download_it_once() {
    let (e, layer_digest, _) = lazy_env().await;
    e.pull_lazy().await.unwrap();
    let wanted = vid(&data_of("usr/big"));
    let before = e.reg.ranged.load(Ordering::SeqCst);
    let results = futures::future::join_all(
        (0..8).map(|_| e.service.fetch_lazy_file(&wanted, &layer_digest)),
    )
    .await;
    assert!(results.iter().all(|r| r.is_ok()));
    let used = e.reg.ranged.load(Ordering::SeqCst) - before;
    assert!(used >= 1);
    let single = {
        let (e2, d2, _) = lazy_env().await;
        e2.pull_lazy().await.unwrap();
        let b = e2.reg.ranged.load(Ordering::SeqCst);
        e2.service.fetch_lazy_file(&wanted, &d2).await.unwrap();
        e2.reg.ranged.load(Ordering::SeqCst) - b
    };
    assert_eq!(used, single);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_the_fuse_fetcher_interface() {
    let (e, layer_digest, _) = lazy_env().await;
    e.pull_lazy().await.unwrap();
    let fetcher: &dyn LazyFileFetcher = &*e.service;
    let (file, nothing) = (vid(b"hello\n"), vid(b"nothing"));
    let layer = layer_digest.to_string();
    // A FUSE thread is a plain thread; the files that wait together are
    // fetched in one call, one answer for each in the order asked.
    let mut fetched = std::thread::scope(|s| {
        s.spawn(|| {
            fetcher.fetch_files_blocking(
                &layer,
                &[file.clone(), nothing.clone()],
                Some(Duration::from_secs(10)),
            )
        })
        .join()
        .unwrap()
    });
    assert_eq!(fetched.len(), 2);
    assert!(fetched.pop().unwrap().is_err());
    assert_eq!(read_file(fetched.pop().unwrap().unwrap()), b"hello\n");
}

/// Complete files in the staging of the (one) staged layer: the contents
/// of these files of the sample, as a container's fetches leave them.
fn stage(e: &Env, names: &[&str]) {
    let area = e.area();
    area.create().unwrap();
    let pool = velarx_storage::FileStore::new(area.layer_files(&area.layer_keys()[0]))
        .unwrap()
        .with_verity(velarx_storage::VerityMode::On);
    for name in names {
        pool.put(velarx_types::digest::Algorithm::Sha256, &data_of(name))
            .unwrap();
    }
}

const ALL: [&str; 3] = ["etc/small", "usr/big", "usr/holes"];

fn linked(e: &Env) -> Vec<&'static str> {
    ALL.into_iter()
        .filter(|n| e.store.contains(&vid(&data_of(n))))
        .collect()
}

/// What the completion finds missing is retrieved into the pool; the files
/// the pool had are not fetched again.  The layer is committed with the
/// link of the same files.
#[tokio::test]
async fn test_completion_retrieves_what_the_pool_lacks() {
    let (e, layer_digest, _) = lazy_env().await;
    let result = e.pull_lazy().await.unwrap();
    stage(&e, &["usr/big"]);
    let before = e.reg.ranged.load(Ordering::SeqCst);
    let image_ref = format!("{}/test:latest", e.host);
    e.service.complete_image(&image_ref).await.unwrap();
    assert!(e.reg.ranged.load(Ordering::SeqCst) > before);
    assert!(e.service.get(&result.id).await.is_ok());
    assert_eq!(
        e.db.get_layer(&layer_digest).await.unwrap().status,
        velarx_db::LayerStatus::Ready
    );
    assert_eq!(linked(&e), ALL);
    // (what was retrieved was in the pool, linked into the store: no copy)
    assert!(e.pooled().is_empty());
    assert_eq!(e.staged_leftovers(), 0);
    assert_eq!(
        e.service
            .complete_image(&image_ref)
            .await
            .unwrap()
            .from("registry")
            .1,
        0
    );
}

/// A retrieval that fails: nothing was linked, whatever the pool had, and
/// the image is still being pulled.
#[tokio::test]
async fn test_a_failed_retrieval_links_nothing() {
    let (e, layer_digest, layer) = lazy_env().await;
    let result = e.pull_lazy().await.unwrap();
    let toc = staged_toc(&staged(&e, &layer_digest));
    // the registry serves a damaged usr/holes: the one file that is missing
    let at = toc
        .entries
        .iter()
        .find(|t| t.name == "usr/holes")
        .unwrap()
        .offset as usize;
    {
        let mut blobs = e.reg.blobs.lock().unwrap();
        let blob = blobs.get_mut(&sha(&layer.blob).to_string()).unwrap();
        for b in blob.iter_mut().skip(at + 8).take(16) {
            *b ^= 0x55;
        }
    }
    stage(&e, &["etc/small", "usr/big"]);
    let image_ref = format!("{}/test:latest", e.host);
    assert!(e.service.complete_image(&image_ref).await.is_err());
    assert_eq!(linked(&e), Vec::<&str>::new(), "nothing is linked");
    assert!(e.service.get(&result.id).await.is_err());
    assert!(e.db.get_layer(&layer_digest).await.is_err());
    assert_eq!(e.staged_leftovers(), 0);
    assert_eq!(e.pooled().len(), 2);
}

/// A crash in the middle of a download leaves no committed partial layer,
/// and the next completion resumes from the pool.
#[tokio::test]
async fn test_a_completion_that_is_interrupted_is_resumed_from_the_pool() {
    let (e, layer_digest, layer) = lazy_env().await;
    let result = e.pull_lazy().await.unwrap();
    let image_ref = format!("{}/test:latest", e.host);
    // the blob is damaged after the first file: the first completion stops
    // with the files it could fetch in the pool
    let damaged = {
        let mut blobs = e.reg.blobs.lock().unwrap();
        let blob = blobs.get_mut(&sha(&layer.blob).to_string()).unwrap();
        let saved = blob.clone();
        for b in blob.iter_mut().skip(1000).take(64) {
            *b ^= 0x55;
        }
        saved
    };
    assert!(e.service.complete_image(&image_ref).await.is_err());
    assert!(e.db.get_layer(&layer_digest).await.is_err());
    assert!(e.service.get(&result.id).await.is_err());
    {
        let mut blobs = e.reg.blobs.lock().unwrap();
        *blobs.get_mut(&sha(&layer.blob).to_string()).unwrap() = damaged;
    }
    e.service.complete_image(&image_ref).await.unwrap();
    assert!(e.service.get(&result.id).await.is_ok());
    assert_eq!(linked(&e), ALL);
}

/// A complete pool commits without a request for a file: the only request
/// is for the tar-split, which the completion fetches.
#[tokio::test]
async fn test_a_complete_pool_is_committed_as_it_is() {
    let (e, layer_digest, _) = lazy_env().await;
    let result = e.pull_lazy().await.unwrap();
    stage(&e, &ALL);
    let before = lazy_requests(&e);
    let image_ref = format!("{}/test:latest", e.host);
    e.service.complete_image(&image_ref).await.unwrap();
    assert_eq!(lazy_requests(&e), before + 1, "only the tar-split");
    assert!(e.service.get(&result.id).await.is_ok());
    assert_eq!(
        e.db.get_layer(&layer_digest).await.unwrap().status,
        velarx_db::LayerStatus::Ready
    );
    assert_eq!(linked(&e), ALL);
    assert!(e.pooled().is_empty());
}

#[tokio::test]
async fn test_two_completions_of_one_image_commit_once() {
    let (e, layer_digest, _) = lazy_env().await;
    let result = e.pull_lazy().await.unwrap();
    stage(&e, &["usr/big"]);
    let image_ref = format!("{}/test:latest", e.host);
    let (a, b) = tokio::join!(
        e.service.complete_image(&image_ref),
        e.service.complete_image(&image_ref)
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(linked(&e), ALL);
    assert!(e.service.get(&result.id).await.is_ok());
    assert_eq!(e.db.list_images().await.unwrap().len(), 1);
    assert_eq!(e.db.layer_digests().await.unwrap(), vec![layer_digest]);
}

/// Two images that share a lazy layer: the layer is committed once, by
/// whichever completes first, and the other image takes it.
#[tokio::test]
async fn test_concurrent_pulls_of_the_same_layer_commit_it_once() {
    let (e, digests, [first, second]) = two_images(&[0, 1], &[1, 0]).await;
    assert_ne!(first.id, second.id);
    // (same layers, other manifests)
    let (first_ref, second_ref) = (
        format!("{}/test:first", e.host),
        format!("{}/test:second", e.host),
    );
    let (a, b) = tokio::join!(
        e.service.complete_image(&first_ref),
        e.service.complete_image(&second_ref)
    );
    a.unwrap();
    b.unwrap();
    let mut keys = e.db.layer_digests().await.unwrap();
    keys.sort();
    let mut want = digests.to_vec();
    want.sort();
    assert_eq!(keys, want);
    assert!(e.service.get(&first.id).await.is_ok());
    assert!(e.service.get(&second.id).await.is_ok());
    assert!(e.pooled().is_empty());
    assert!(e.area().layer_keys().is_empty());
}

/// A file two layers of an image share is staged once, in the staging of
/// the layer it was read from: the second here, not the first, which the
/// completion fetches it into.  The completion commits it from there.
#[tokio::test]
async fn test_a_shared_file_staged_in_the_second_layer_is_committed() {
    let (e, [_, second], [first, _]) = two_images(&[0, 1], &[1]).await;
    e.service
        .fetch_lazy_file(&vid(b"hello\n"), &second)
        .await
        .unwrap();
    e.service
        .complete_image(&format!("{}/test:first", e.host))
        .await
        .unwrap();
    assert!(e.service.get(&first.id).await.is_ok());
}

/// A pooled file that is not what its name says is not linked, and the
/// proof does not fetch it behind the link: the commit fails and the image
/// is still being pulled.
#[tokio::test]
async fn test_a_pooled_file_the_link_refuses_leaves_the_image_pulling() {
    let (e, layer_digest, _) = lazy_env().await;
    let result = e.pull_lazy().await.unwrap();
    stage(&e, &["etc/small", "usr/holes"]);
    let files =
        velarx_storage::FileStore::new(e.area().layer_files(&e.area().layer_keys()[0])).unwrap();
    let path = files.local_path(&vid(&data_of("usr/big"))).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"not usr/big").unwrap();
    let before = lazy_requests(&e);
    let image_ref = format!("{}/test:latest", e.host);
    let err = e.service.complete_image(&image_ref).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("not the fs-verity digest it is known by"),
        "{err}"
    );
    assert_eq!(lazy_requests(&e), before + 1, "only the tar-split");
    assert!(e.service.get(&result.id).await.is_err());
    assert!(e.db.get_layer(&layer_digest).await.is_err());
    assert!(!e.store.contains(&vid(&data_of("usr/big"))));
    // the name that lied is gone from the pool: the next try fetches the
    // file and commits (it does not meet the same file for ever)
    assert!(!path.exists());
    e.service.complete_image(&image_ref).await.unwrap();
    assert!(e.service.get(&result.id).await.is_ok());
    assert_eq!(linked(&e), ALL);
}

/// `[storage] sync`: the files of a layer are written to the disk once they
/// are complete and sealed, before they leave the staging area (one
/// `syncfs`, and one for their names before the rows), never while they are
/// fetched into the pool; without it, never.
#[tokio::test]
async fn test_a_completion_syncs_the_files_only_as_storage_sync_says() {
    for sync in [
        velarx_base::sync::SyncMode::Syncfs,
        velarx_base::sync::SyncMode::None,
    ] {
        let (e, layer_digest, _) = lazy_env().await;
        let result = e.pull_lazy().await.unwrap();
        let store = std::sync::Arc::new(
            velarx_storage::FileStore::new(e.store.root())
                .unwrap()
                .with_sync(sync),
        );
        let pool = velarx_core::storage_driver::Pool::of(store.clone());
        let service = std::mem::ManuallyDrop::new(
            velarx_core::services::ImageService::new(
                e.db.clone(),
                pool,
                e.staging.clone(),
                velarx_storage::VerityMode::Off,
            )
            .unwrap()
            // (as the environment's: in this process, no window)
            .with_pull_config(velarx_config::PullConfig {
                lazy_window_files: 0,
                worker_path: Some(registry_bin().into()),
                ..Default::default()
            })
            .unwrap()
            .with_resolver(e.client())
            .with_origin(e.origin.clone()),
        );
        // a fetch into the pool: a file in progress is never synced
        service
            .fetch_lazy_file(&vid(b"hello\n"), &layer_digest)
            .await
            .unwrap();
        assert_eq!(store.barriers(), 0, "{sync:?}: a fetch into the pool");
        let image_ref = format!("{}/test:latest", e.host);
        service.complete_image(&image_ref).await.unwrap();
        assert!(service.get(&result.id).await.is_ok());
        let want = match sync {
            velarx_base::sync::SyncMode::Syncfs => 2,
            velarx_base::sync::SyncMode::None => 0,
        };
        assert_eq!(store.barriers(), want, "{sync:?}: the commit of the layer");
    }
}

/// Pull `test:<tag>` lazily.
async fn pull_lazy_tag(e: &Env, tag: &str) -> velarx_core::services::PullResult {
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    e.service
        .pull_lazy_with_client(
            &e.client(),
            &format!("{}/test:{tag}", e.host),
            velarx_proto::lazy::LazyPolicy::Progressive,
            tx,
        )
        .await
        .unwrap()
}

/// Two images, `first` of the layers `a` and `second` of the layers `b`
/// (indexes of `layers`), pulled lazily.
async fn two_images(
    a: &[usize],
    b: &[usize],
) -> (
    Env,
    [velarx_db::LayerKey; 2],
    [velarx_core::services::PullResult; 2],
) {
    let e = env_with(velarx_config::PullConfig {
        lazy_window_files: 0,
        ..Default::default()
    })
    .await;
    let layers = [build_chunked(&sample()), build_chunked(&sample()[..2])];
    for (tag, which) in [("first", a), ("second", b)] {
        let list: Vec<&Built> = which.iter().map(|&i| &layers[i]).collect();
        publish_arch(&e.reg, &list, &vec![ZSTD; list.len()], "amd64", tag);
    }
    let digests = [layers[0].key(), layers[1].key()];
    let results = [
        pull_lazy_tag(&e, "first").await,
        pull_lazy_tag(&e, "second").await,
    ];
    (e, digests, results)
}

/// Another image completed every lazy layer of this one: the next
/// completion commits it without a fetch.
#[tokio::test]
async fn test_an_image_whose_lazy_layers_another_image_committed_is_committed() {
    let (e, _, [first, second]) = two_images(&[0, 1], &[0]).await;
    assert_ne!(first.id, second.id);
    e.service
        .complete_image(&format!("{}/test:first", e.host))
        .await
        .unwrap();
    assert!(e.service.get(&first.id).await.is_ok());
    assert!(
        e.service.get(&second.id).await.is_err(),
        "nothing looked at it yet: it is still a pull"
    );
    let before = lazy_requests(&e);
    e.service
        .complete_image(&format!("{}/test:second", e.host))
        .await
        .unwrap();
    assert!(e.service.get(&second.id).await.is_ok());
    assert_eq!(lazy_requests(&e), before, "nothing was fetched");
    assert_eq!(e.staged_leftovers(), 0);
    assert!(e.area().pulls().is_empty());
}

/// An image with a layer another image committed and one of its own: the
/// completion fetches only the second, and the image is committed.
#[tokio::test]
async fn test_an_image_with_one_shared_and_one_own_lazy_layer_is_completed() {
    let (e, digests, [_, second]) = two_images(&[0], &[0, 1]).await;
    e.service
        .complete_image(&format!("{}/test:first", e.host))
        .await
        .unwrap();
    assert_eq!(
        e.db.get_layer(&digests[0]).await.unwrap().status,
        velarx_db::LayerStatus::Ready
    );
    assert!(e.db.get_layer(&digests[1]).await.is_err());
    assert!(e.service.get(&second.id).await.is_err());
    e.service
        .complete_image(&format!("{}/test:second", e.host))
        .await
        .unwrap();
    assert!(e.service.get(&second.id).await.is_ok());
    assert_eq!(
        e.db.get_layer(&digests[1]).await.unwrap().status,
        velarx_db::LayerStatus::Ready
    );
    assert_eq!(e.staged_leftovers(), 0);
}

/// A layer of the store that is not what the configuration says is refused:
/// the image stays a pull and the call says so.
#[tokio::test]
async fn test_a_stored_layer_with_another_diff_id_is_refused_by_the_commit() {
    let (e, digests, [_, second]) = two_images(&[0, 1], &[0]).await;
    e.service
        .complete_image(&format!("{}/test:first", e.host))
        .await
        .unwrap();
    let (digest, wrong) = (digests[0].to_string(), sha(b"another"));
    e.db.conn()
        .call(move |c| {
            c.execute(
                "UPDATE layers SET diff_id = ?2 WHERE id = ?1",
                [digest, wrong.to_string()],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let err = e
        .service
        .complete_image(&format!("{}/test:second", e.host))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("diff id"), "{err}");
    assert!(e.service.get(&second.id).await.is_err());
}

// Lazy layers pulled with what only the pulling command had: the completion
// reaches the registry the way the pull did, and asks again for what is not
// stored.

use velarx_core::services::{ImageService, PullOptions};
use velarx_registry::auth::RegistryAccess;
use velarx_registry::certs::RawCerts;

/// A service on the database and the store of `e` that trusts no registry
/// (registries.conf has no insecure host): what it reaches over TLS is
/// verified unless a pull says otherwise.
fn strict_service(e: &Env) -> std::mem::ManuallyDrop<ImageService> {
    std::mem::ManuallyDrop::new(
        ImageService::new(
            e.db.clone(),
            e.pool(),
            e.staging.clone(),
            velarx_storage::VerityMode::Off,
        )
        .unwrap()
        .with_pull_config(velarx_config::PullConfig {
            lazy_window_files: 0,
            worker_path: Some(registry_bin().into()),
            ..Default::default()
        })
        .unwrap()
        .with_resolver(client_conf(""))
        .with_origin({
            // (its own fetcher, which trusts no registry either, on the
            // staging of `e`)
            let dir = e._tmp.path().join("strict");
            std::fs::create_dir_all(&dir).unwrap();
            let (spawner, _) =
                fetcher_spawner_with(&dir, &e.staging, "", &velarx_config::Config::default());
            velarx_content::list::RegistryOrigin::with_shared(spawner, &Default::default())
        }),
    )
}

async fn pull_lazy_with(
    service: &ImageService,
    reference: &str,
    options: &PullOptions,
) -> velarx_types::ImageResult<velarx_core::services::PullResult> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    service
        .pull_with(
            reference,
            velarx_proto::lazy::LazyPolicy::Progressive,
            options,
            tx,
        )
        .await
}

/// A lazy image behind an HTTPS front with a self-signed certificate.
async fn https_env() -> (Env, TlsFront, velarx_db::LayerKey, String) {
    let (e, digest, _) = lazy_env().await;
    let front = tls_front(&e.host);
    let reference = format!("{}/test:latest", front.host);
    (e, front, digest, reference)
}

/// All the text the database holds, to look for what must not be there.
async fn database_text(e: &Env) -> String {
    e.db.conn()
        .call(|c| {
            let tables: Vec<String> = c
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            let mut text = String::new();
            for t in tables {
                let columns: Vec<String> = c
                    .prepare(&format!("PRAGMA table_info('{t}')"))?
                    .query_map([], |r| r.get(1))?
                    .collect::<Result<_, _>>()?;
                let mut stmt = c.prepare(&format!("SELECT * FROM \"{t}\""))?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    for i in 0..columns.len() {
                        match row.get_ref(i)? {
                            rusqlite::types::ValueRef::Text(b)
                            | rusqlite::types::ValueRef::Blob(b) => {
                                text += &String::from_utf8_lossy(b);
                            }
                            other => text += &format!("{other:?}"),
                        }
                        text.push('|');
                    }
                    text.push('\n');
                }
            }
            Ok(text)
        })
        .await
        .unwrap()
}

/// All the text of the staging area, to look for what must not be there.
fn staging_text(e: &Env) -> String {
    fn walk(dir: &std::path::Path, text: &mut String) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, text);
            } else if let Ok(bytes) = std::fs::read(&path) {
                *text += &String::from_utf8_lossy(&bytes);
            }
        }
    }
    let mut text = String::new();
    walk(e.area().root(), &mut text);
    text
}

/// Change what `layer.json` of the staged layer says.
fn edit_layer(e: &Env, key: &velarx_db::LayerKey, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = e.area().layer_dir(key).join("layer.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(&mut v);
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
}

/// `--tls-verify=false` at the pull: the completion of its layers does not
/// verify either, for that registry; the staged layer says so and the
/// registry has nothing else to say about it.
#[tokio::test]
async fn test_a_layer_pulled_without_tls_verification_is_completed_the_same_way() {
    let (e, _front, digest, reference) = https_env().await;
    let service = strict_service(&e);
    let options = PullOptions {
        tls_verify: false,
        ..Default::default()
    };
    let pulled = pull_lazy_with(&service, &reference, &options)
        .await
        .unwrap();
    let reach = staged(&e, &digest).meta.reach;
    assert!(!reach.tls_verify && !reach.creds && !reach.certs);
    service.complete_image(&reference).await.unwrap();
    assert!(service.get(&pulled.id).await.is_ok());
    assert_eq!(
        e.db.get_layer(&digest).await.unwrap().status,
        velarx_db::LayerStatus::Ready
    );
}

/// A layer that is not marked as pulled without verification is verified:
/// the certificate is refused and the image stays lazy.
#[tokio::test]
async fn test_a_layer_pulled_with_verification_is_verified_by_its_completion() {
    let (e, _front, digest, reference) = https_env().await;
    let service = strict_service(&e);
    let options = PullOptions {
        tls_verify: false,
        ..Default::default()
    };
    let pulled = pull_lazy_with(&service, &reference, &options)
        .await
        .unwrap();
    edit_layer(&e, &digest, |v| v["reach"]["tls_verify"] = true.into());
    // (the completion of another process: the list of fetchers the pull
    // opened is not at hand)
    let service = strict_service(&e);
    let err = service.complete_image(&reference).await.unwrap_err();
    let text = err.to_string().to_lowercase();
    assert!(
        text.contains("certificate") || text.contains("tls") || text.contains("ssl"),
        "{text}"
    );
    assert!(service.get(&pulled.id).await.is_err());
    assert!(e.db.get_layer(&digest).await.is_err());
}

/// `--tls-verify=false` is for the registry the row names: in one
/// completion, a layer of registry A pulled without verification does not
/// turn it off for a layer of registry B whose row says to verify.
#[tokio::test]
async fn test_tls_verification_off_for_one_registry_is_not_off_for_another() {
    let e = env_with(velarx_config::PullConfig {
        lazy_window_files: 0,
        ..Default::default()
    })
    .await;
    // (B's layer has a file of its own, which only B can give)
    let own = Item::File {
        name: "opt/only-on-b",
        data: b"only on registry B\n".repeat(100),
        chunk: 4096,
    };
    let layers = [build_chunked(&sample()), build_chunked(&[own])];
    e.publish(&[&layers[0], &layers[1]], &[ZSTD, ZSTD]);
    let (a, b) = (tls_front(&e.host), tls_front(&e.host));
    let reference = format!("{}/test:latest", a.host);
    let service = strict_service(&e);
    let options = PullOptions {
        tls_verify: false,
        ..Default::default()
    };
    let pulled = pull_lazy_with(&service, &reference, &options)
        .await
        .unwrap();
    let on_b = layers[1].key();
    let registry_b = staged(&e, &on_b)
        .meta
        .registry_ref
        .unwrap()
        .replace(&a.host, &b.host);
    let set_b = |tls_verify: bool| {
        edit_layer(&e, &on_b, |v| {
            v["registry_ref"] = registry_b.clone().into();
            v["reach"]["tls_verify"] = tls_verify.into();
        })
    };
    set_b(true);
    let service = strict_service(&e);
    let err = service.complete_image(&reference).await.unwrap_err();
    let text = err.to_string().to_lowercase();
    assert!(
        text.contains("certificate") || text.contains("tls") || text.contains("ssl"),
        "{text}"
    );
    assert!(service.get(&pulled.id).await.is_err());
    assert!(e.area().layer(&on_b).unwrap().is_some());

    // (B answers: it was the verification that refused it)
    set_b(false);
    service.complete_image(&reference).await.unwrap();
    assert!(service.get(&pulled.id).await.is_ok());
}

/// `--creds` at the pull: the secret is nowhere in the database, the row
/// says only that credentials were used; the completion without them fails
/// naming the registry and the flag, and with them it works.
#[tokio::test]
async fn test_a_layer_pulled_with_creds_needs_them_again() {
    let (e, digest, _) = lazy_env().await;
    let service = strict_service(&e);
    let secret = "s3cr3t-pa55word-of-the-test";
    let creds = velarx_registry::Credentials::parse_creds(&format!("alice:{secret}")).unwrap();
    let access = RegistryAccess {
        creds: Some(creds),
        ..Default::default()
    };
    // (plain HTTP, which a client of this service accepts with --tls-verify=false)
    let reference = format!("{}/test:latest", e.host);
    let options = PullOptions {
        tls_verify: false,
        access: access.clone(),
        ..Default::default()
    };
    let pulled = pull_lazy_with(&service, &reference, &options)
        .await
        .unwrap();
    let reach = staged(&e, &digest).meta.reach;
    assert!(reach.creds && !reach.certs && !reach.tls_verify);
    let text = database_text(&e).await + &staging_text(&e);
    assert!(
        !text.contains(secret) && !text.contains("alice"),
        "a secret is stored"
    );
    let before = lazy_requests(&e);

    // (a service that did not make the pull: it has not been given them)
    let service = strict_service(&e);
    let err = service.complete_image(&reference).await.unwrap_err();
    // (a refusal of the access: the completer of the pull waits for the
    // credentials, `needs-credentials`, it does not fail the pull)
    assert!(
        matches!(err, velarx_types::ImageError::Unauthorized(_)),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(text.contains(&e.host) && text.contains("--creds"), "{text}");
    assert!(text.contains("image complete"), "{text}");
    assert_eq!(lazy_requests(&e), before, "no request without them");
    assert!(service.get(&pulled.id).await.is_err());

    service
        .complete_image_with(&reference, access)
        .await
        .unwrap();
    assert!(service.get(&pulled.id).await.is_ok());
    assert!(!(database_text(&e).await + &staging_text(&e)).contains(secret));
}

/// What a [`password_front`] was sent: the repository of each request that
/// had an `Authorization`, and the user and password of it.
type Sent = Arc<Mutex<Vec<(String, String)>>>;

/// A registry whose repositories each ask for basic credentials of their own,
/// `(repository, user:password)`; what has them is passed to the repository
/// `test` of `backend`, so that all of them have the same image.
async fn password_front(backend: &str, repositories: &[(&str, &str)]) -> (String, Sent) {
    use axum::http::{header, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use base64::Engine as _;
    let sent = Sent::default();
    let wanted: Vec<(String, String)> = repositories
        .iter()
        .map(|(r, c)| (r.to_string(), c.to_string()))
        .collect();
    let (backend, log) = (format!("http://{backend}"), sent.clone());
    let app = axum::Router::new().fallback(move |mut req: axum::extract::Request| {
        let (backend, wanted, log) = (backend.clone(), wanted.clone(), log.clone());
        async move {
            let path = (req.uri().path_and_query())
                .map(|p| p.as_str().to_string())
                .unwrap_or_default();
            let repository = path.split('/').nth(2).unwrap_or_default().to_string();
            let given = req.headers_mut().remove(header::AUTHORIZATION);
            let given = given.and_then(|v| {
                let text = v.to_str().ok()?.strip_prefix("Basic ")?.to_string();
                let text = base64::engine::general_purpose::STANDARD.decode(text);
                String::from_utf8(text.ok()?).ok()
            });
            if let Some(given) = &given {
                log.lock()
                    .unwrap()
                    .push((repository.clone(), given.clone()));
            }
            // (`/v2/`, of no repository, takes any of them)
            let allowed = wanted.iter().any(|(r, c)| {
                (repository.is_empty() || *r == repository) && given == Some(c.clone())
            });
            if !allowed {
                let challenge = HeaderValue::from_static("Basic realm=\"test\"");
                return (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, challenge)],
                )
                    .into_response();
            }
            let path = path.replacen(&format!("/v2/{repository}/"), "/v2/test/", 1);
            let mut headers = req.headers().clone();
            headers.remove(header::HOST);
            let reply = reqwest::Client::new()
                .request(req.method().clone(), format!("{backend}{path}"))
                .headers(headers)
                .send()
                .await
                .unwrap();
            let (status, mut headers) = (reply.status(), reply.headers().clone());
            // (the body below is whole: the framing is this server's)
            headers.remove(header::TRANSFER_ENCODING);
            let body = reply.bytes().await.unwrap();
            let mut answer = axum::body::Body::from(body).into_response();
            *answer.status_mut() = status;
            answer.headers_mut().extend(headers);
            answer
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (host, sent)
}

/// The requests of `repository` were sent `creds` and nothing else, and there
/// were some.
fn assert_sent(sent: &Sent, repository: &str, creds: &str) {
    let sent = sent.lock().unwrap();
    let mut of_it = sent.iter().filter(|(r, _)| r == repository).peekable();
    assert!(of_it.peek().is_some(), "{repository}: {sent:?}");
    assert!(of_it.all(|(_, c)| c == creds), "{repository}: {sent:?}");
}

fn options_with(access: RegistryAccess) -> PullOptions {
    PullOptions {
        tls_verify: false,
        access,
        ..Default::default()
    }
}

fn creds(creds: &str) -> RegistryAccess {
    RegistryAccess {
        creds: Some(velarx_registry::Credentials::parse_creds(creds).unwrap()),
        ..Default::default()
    }
}

/// What `--authfile` sends: one entry, for `key`.
fn auth_entry(key: &str, user_password: &str) -> RegistryAccess {
    let creds = velarx_registry::Credentials::parse_creds(user_password).unwrap();
    RegistryAccess {
        auths: [(key.to_string(), creds)].into(),
        ..Default::default()
    }
}

async fn pull_full_with(
    service: &ImageService,
    reference: &str,
    options: &PullOptions,
) -> velarx_types::ImageResult<velarx_core::services::PullResult> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    service
        .pull_with(reference, velarx_proto::lazy::LazyPolicy::Full, options, tx)
        .await
}

/// The credentials of a command are for its registry only: after pulls from
/// two registries with different passwords, the layers of one are fetched
/// with its own, and a pull that joins the lazy one from a third registry
/// (the same image) does not send its password to the first.
#[tokio::test(flavor = "multi_thread")]
async fn test_the_creds_of_a_registry_never_reach_another() {
    let (a, layer_a, _) = lazy_env().await;
    let b = env_with(velarx_config::PullConfig::default()).await;
    let other = build_chunked(&[Item::File {
        name: "only-in-b",
        data: b"the second registry\n".to_vec(),
        chunk: 4096,
    }]);
    b.publish(&[&other], &[ZSTD]);
    let (front_a, sent_a) = password_front(&a.host, &[("test", "alice:secret-of-a")]).await;
    let (front_b, sent_b) = password_front(&b.host, &[("test", "bob:secret-of-b")]).await;
    let (front_c, sent_c) = password_front(&a.host, &[("test", "carol:secret-of-c")]).await;
    let service = strict_service(&a);
    let image_a = format!("{front_a}/test:latest");
    let image_b = format!("{front_b}/test:latest");
    let alice = options_with(creds("alice:secret-of-a"));
    let bob = options_with(creds("bob:secret-of-b"));
    pull_lazy_with(&service, &image_a, &alice).await.unwrap();
    pull_lazy_with(&service, &image_b, &bob).await.unwrap();
    service
        .complete_image_with(&image_b, bob.access.clone())
        .await
        .unwrap();

    let file = service
        .fetch_lazy_file(&vid(b"hello\n"), &layer_a)
        .await
        .unwrap();
    assert_eq!(read_file(file), b"hello\n");

    // (an eager pull of the same image from C waits for the pull from A,
    // whose layers are fetched with what was given for A)
    let carol = options_with(creds("carol:secret-of-c"));
    pull_full_with(&service, &format!("{front_c}/test:latest"), &carol)
        .await
        .unwrap();
    assert_sent(&sent_a, "test", "alice:secret-of-a");
    assert_sent(&sent_b, "test", "bob:secret-of-b");
    assert_sent(&sent_c, "test", "carol:secret-of-c");
}

/// The repositories of one registry are not one trust domain: a pull of the
/// same image from another one, which joins the lazy pull, does not have its
/// password sent for the layers of the first.
#[tokio::test(flavor = "multi_thread")]
async fn test_the_creds_of_a_repository_never_reach_another() {
    let (e, layer, _) = lazy_env().await;
    let passwords = [("test", "alice:of-test"), ("other", "bob:of-other")];
    let (front, sent) = password_front(&e.host, &passwords).await;
    let service = strict_service(&e);
    let test = format!("{front}/test:latest");
    let other = format!("{front}/other:latest");
    let bob = options_with(creds("bob:of-other"));
    pull_lazy_with(&service, &test, &options_with(creds("alice:of-test")))
        .await
        .unwrap();
    pull_lazy_with(&service, &other, &bob).await.unwrap();
    service
        .fetch_lazy_file(&vid(b"hello\n"), &layer)
        .await
        .unwrap();
    pull_full_with(&service, &other, &bob).await.unwrap();
    assert_sent(&sent, "test", "alice:of-test");
    assert_sent(&sent, "other", "bob:of-other");
}

/// A service that has only what the second repository was given asks for
/// what the layers of the first need: by name, by id (which says no
/// repository for `--creds`), and not after an auth file says it has some.
#[tokio::test(flavor = "multi_thread")]
async fn test_a_layer_of_another_repository_gets_only_what_an_auth_file_names() {
    let (e, _, _) = lazy_env().await;
    let passwords = [("test", "alice:of-test"), ("other", "bob:of-other")];
    let (front, sent) = password_front(&e.host, &passwords).await;
    let test = format!("{front}/test:latest");
    let other = format!("{front}/other:latest");
    let bob = options_with(creds("bob:of-other"));
    let first = strict_service(&e);
    let pulled = pull_lazy_with(&first, &test, &options_with(creds("alice:of-test")))
        .await
        .unwrap();

    // (a service that was not given alice's)
    let service = strict_service(&e);
    pull_lazy_with(&service, &other, &bob).await.unwrap();
    service
        .complete_image_with(&other, bob.access.clone())
        .await
        .unwrap_err();
    let err = service
        .complete_image_with(&pulled.id, bob.access.clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(&format!("{front}/other")) && err.contains(&format!("{front}/test")),
        "{err}"
    );
    assert_sent(&sent, "test", "alice:of-test");

    // (an entry of an auth file names the repository it is for)
    let entry = auth_entry(&format!("{front}/test"), "alice:of-test");
    service
        .complete_image_with(&pulled.id, entry)
        .await
        .unwrap();
    assert!(service.get(&pulled.id).await.is_ok());
    assert_sent(&sent, "test", "alice:of-test");
    assert_sent(&sent, "other", "bob:of-other");
}

/// `--cert-dir` at the pull: the registry is verified with the certificate
/// the command brought, which is not stored; the completion needs it again.
#[tokio::test]
async fn test_a_layer_pulled_with_a_cert_dir_needs_it_again() {
    let (e, front, digest, reference) = https_env().await;
    let service = strict_service(&e);
    let access = RegistryAccess {
        certs: Some(RawCerts {
            ca: vec![front.ca.clone()],
            ..Default::default()
        }),
        ..Default::default()
    };
    let options = PullOptions {
        access: access.clone(),
        ..Default::default()
    };
    let pulled = pull_lazy_with(&service, &reference, &options)
        .await
        .unwrap();
    let reach = staged(&e, &digest).meta.reach;
    assert!(reach.certs && reach.tls_verify && !reach.creds);
    let pem = front.ca.lines().nth(1).unwrap().to_string();
    assert!(
        !(database_text(&e).await + &staging_text(&e)).contains(&pem),
        "a certificate is stored"
    );

    // (a service that did not make the pull: it has not been given them)
    let service = strict_service(&e);
    let err = service.complete_image(&reference).await.unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains(&front.host) && text.contains("--cert-dir"),
        "{text}"
    );
    assert!(service.get(&pulled.id).await.is_err());

    service
        .complete_image_with(&reference, access)
        .await
        .unwrap();
    assert!(service.get(&pulled.id).await.is_ok());
}

/// A miss of a file that a fetch of a lower urgency (the completion's
/// batch, a read-ahead) has in flight is asked for on its own at once: it
/// does not wait for that batch.  The registry answers a blob request only
/// when a second one came (the rendezvous): the batch alone would wait for
/// the rendezvous to give up.
#[tokio::test(flavor = "multi_thread")]
async fn test_a_miss_does_not_wait_for_the_batch_it_falls_into() {
    use velarx_content::fetcher::fetch::Urgency;
    let (e, layer, _) = lazy_env().await;
    e.pull_lazy().await.unwrap();
    let file = vid(&data_of("usr/big"));
    e.reg.rendezvous.store(2, Ordering::SeqCst);
    let batch = {
        let (service, file) = (e.service.clone(), file.clone());
        tokio::spawn(async move {
            service
                .stage_lazy(&layer, vec![file], Urgency::Background)
                .await
        })
    };
    // (the batch is in flight once its request arrived)
    let mut arrived = e.reg.arrived.subscribe();
    arrived.wait_for(|n| *n >= 1).await.unwrap();
    e.service.fetch_lazy_file(&file, &layer).await.unwrap();
    batch.await.unwrap().unwrap();
    assert!(
        !e.reg.apart.load(Ordering::SeqCst),
        "the miss waited for the batch it fell into"
    );
    assert!(e.pooled().contains(&file));
}

/// The FUSE servers of a layer ask the engine service of the store
/// (`org.velarx.ImageFetch`, one socket for every layer): with the token of
/// the layer and for its own files only; the fetches of one file, from any
/// number of connections at once, are one fetch, and the engine hands the
/// file over measured, as the descriptor of its reply.
#[tokio::test(flavor = "multi_thread")]
async fn test_the_fetches_of_a_layer_are_one_fetch_through_the_engine() {
    use std::collections::HashMap;
    use velarx_content::imagefetch::Client;
    use velarx_core::image_fetch::{Proxy, ProxyEndpoint};
    let (e, layer, _) = lazy_env().await;
    let id = e.pull_lazy().await.unwrap().id;
    let key = layer.to_string();
    let tokens = HashMap::from([(key.clone(), e.area().layer_token(&layer).unwrap())]);
    let services = tempfile::tempdir().unwrap();
    let endpoint = ProxyEndpoint::new((*e.service).clone(), tokio::runtime::Handle::current());
    let _proxy = Proxy::start(services.path(), endpoint, Vec::new(), None).unwrap();
    // a second engine cannot serve the same store
    let again = ProxyEndpoint::new((*e.service).clone(), tokio::runtime::Handle::current());
    assert!(Proxy::start(services.path(), again, Vec::new(), None).is_err());
    let socket = velarx_content::imagefetch::socket(services.path());
    // (the connections come through a connector, as in the FUSE server)
    let connector = std::sync::Arc::new(
        velarx_sys::connector::Connector::start_beside_idle_threads(&socket).unwrap(),
    );
    let (data, file) = (data_of("usr/big"), vid(&data_of("usr/big")));
    let deadline = || Some(std::time::Instant::now() + Duration::from_secs(60));
    let before = lazy_requests(&e);
    let answers = tokio::task::spawn_blocking({
        let (connector, socket, tokens, file, key, id) = (
            connector.clone(),
            socket.clone(),
            tokens.clone(),
            file.clone(),
            key.clone(),
            id.clone(),
        );
        move || {
            let threads: Vec<_> = (0..4)
                .map(|_| {
                    let client = Client::through(
                        connector.clone(),
                        socket.clone(),
                        id.clone(),
                        tokens.clone(),
                    );
                    let (file, key) = (file.clone(), key.clone());
                    std::thread::spawn(move || {
                        let mut got = client.fetch(&key, &[file], deadline()).unwrap();
                        let mut bytes = Vec::new();
                        std::io::Read::read_to_end(&mut got.remove(0).unwrap(), &mut bytes)
                            .unwrap();
                        bytes
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        }
    })
    .await
    .unwrap();
    assert!(answers.iter().all(|a| *a == data));
    assert!(e.pooled().contains(&file));
    let one = lazy_requests(&e) - before;
    assert!(one > 0);
    tokio::task::spawn_blocking({
        let (connector, socket, tokens, file, key, id) = (
            connector.clone(),
            socket.clone(),
            tokens.clone(),
            file.clone(),
            key.clone(),
            id.clone(),
        );
        move || {
            Client::through(connector, socket, id, tokens)
                .fetch(&key, &[file], deadline())
                .unwrap()
                .remove(0)
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(lazy_requests(&e) - before, one);
    let refused = tokio::task::spawn_blocking(move || {
        let other = "sha256:".to_string() + &"2".repeat(64);
        let fetch = |tokens: HashMap<String, String>, layer: &str, file: &str| {
            Client::through(connector.clone(), socket.clone(), id.clone(), tokens)
                .fetch(layer, &[file.to_string()], deadline())
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        // (a well-formed digest that is no file of the layer)
        let stranger = vid(b"a file the layer does not have");
        let not_a_file = fetch(tokens.clone(), &key, &stranger);
        assert!(not_a_file.contains("InvalidArgument"), "{not_a_file}");
        let token = tokens[&key].clone();
        (
            fetch(HashMap::from([(key.clone(), "0".repeat(32))]), &key, &file),
            // (the token of a layer is not the token of another)
            fetch(HashMap::from([(other.clone(), token)]), &other, &file),
        )
    })
    .await
    .unwrap();
    assert!(refused.0.contains("Refused"), "{}", refused.0);
    assert!(refused.1.contains("Refused"), "{}", refused.1);
}

/// A cancelled pull leaves nothing in the staging area: its layers and the
/// files its containers or its completer fetched into the pool go with it
/// (no file is left that no pull wants, which `system check` reports).
#[tokio::test]
async fn test_a_cancelled_pull_leaves_no_file_in_the_pool() {
    let (e, layer_digest, _) = lazy_env().await;
    e.pull_lazy().await.unwrap();
    e.service
        .fetch_lazy_file(&vid(b"hello\n"), &layer_digest)
        .await
        .unwrap();
    assert_eq!(e.pooled().len(), 1);
    let image_ref = format!("{}/test:latest", e.host);
    e.service.cancel_pull(&image_ref, false).await.unwrap();
    assert!(e.service.pulls().await.unwrap().is_empty());
    assert!(e.pooled().is_empty(), "{:?}", e.pooled());
    assert!(e.area().layer_keys().is_empty());
    // (and nothing of it went to the store)
    assert!(!e.store.contains(&vid(b"hello\n")));
}

/// Two engines (two processes, each with its own funnel; here two services
/// on one store) and one layer: the second waits for the lease of the layer
/// that the first holds while it stages, then finds what it staged and asks
/// no fetcher for it.  The wait is the kernel's: the lock is given when the
/// holder lets go, nothing polls.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_an_engine_waits_for_the_lease_of_a_layer_and_fetches_nothing_again() {
    let (e, layer_digest, _) = lazy_env().await;
    e.pull_lazy().await.unwrap();
    let other = strict_service(&e);
    // the first engine stages the layer: it holds its lease
    let lease = e.area().lease_layer(&layer_digest).unwrap();
    let file = vid(&data_of("usr/big"));
    let waiting = {
        let (other, file) = ((*other).clone(), file.clone());
        tokio::spawn(async move { other.fetch_lazy_file(&file, &layer_digest).await })
    };
    // (whatever the order: the second has not fetched before the lease goes)
    let before = lazy_requests(&e);
    stage(&e, &["usr/big"]);
    drop(lease);
    let fetched = waiting.await.unwrap().unwrap();
    assert_eq!(read_file(fetched), data_of("usr/big"));
    assert!(e.staged(&layer_digest, &file));
    assert_eq!(
        lazy_requests(&e),
        before,
        "the staged file was fetched again"
    );
}

/// One file of a layer that does not match its table of contents fails
/// alone: the file asked for with it, in the same request, is staged.
#[tokio::test]
async fn test_a_bad_file_does_not_fail_the_file_fetched_with_it() {
    let e = env().await;
    // (bytes that do not compress: a byte changed in the middle of a frame is
    // still a frame, of other bytes)
    let noise = |seed: u32| -> Vec<u8> {
        let mut x = seed;
        (0..100_000)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect()
    };
    let (good, bad) = (noise(1), noise(2));
    let items = vec![
        Item::File {
            name: "a",
            data: good.clone(),
            chunk: 8192,
        },
        Item::File {
            name: "b",
            data: bad.clone(),
            chunk: 8192,
        },
    ];
    let mut layer = build_chunked(&items);
    let original = frame(&bad[..8192]);
    let at = layer
        .blob
        .windows(original.len())
        .position(|w| w == original)
        .unwrap();
    layer.blob[at + original.len() / 2] ^= 0xff;
    e.publish(&[&layer], &[ZSTD]);
    e.pull_lazy().await.unwrap();
    // (the window brings `b` with `a`)
    e.service
        .fetch_lazy_file(&vid(&good), &layer.key())
        .await
        .unwrap();
    assert!(e
        .service
        .fetch_lazy_file(&vid(&bad), &layer.key())
        .await
        .is_err());
}

/// A daemon of its own store (`velarx varlink`), whose service manager is
/// the socket `manager` (`NOTIFY_SOCKET`), started as the manager starts it
/// with the descriptors it keeps, `stored` (by name: `LISTEN_FDS`,
/// `LISTEN_FDNAMES`, from 3); ready when this returns.
fn start_daemon(
    base: &std::path::Path,
    manager: &(std::path::PathBuf, std::os::unix::net::UnixDatagram),
    stored: Option<&(String, std::os::fd::OwnedFd)>,
) -> std::process::Child {
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(base.join("daemon.log"))
        .unwrap();
    let mut cmd = Command::new("sh");
    cmd.arg("-c");
    match stored {
        Some((name, fd)) => {
            cmd.arg(format!(
                "LISTEN_PID=$$ LISTEN_FDS=1 LISTEN_FDNAMES={name} exec \"$0\" \"$@\""
            ));
            velarx_sys::spawn::pass_as_fd3(&mut cmd, fd.as_raw_fd());
        }
        None => {
            cmd.arg("exec \"$0\" \"$@\"");
        }
    }
    let daemon = cmd
        .arg(worker())
        .arg("--config")
        .arg(base.join("config.toml"))
        .args(["--log-level", "info", "varlink"])
        .env("HOME", base.join("home"))
        .env("XDG_RUNTIME_DIR", base.join("run"))
        .env("NOTIFY_SOCKET", &manager.0)
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    assert!(
        crate::daemon_tests::wait_ready(&daemon, &manager.1, Duration::from_secs(60)),
        "the daemon did not start: {}",
        std::fs::read_to_string(base.join("daemon.log")).unwrap_or_default()
    );
    daemon
}

/// Stop the daemon `daemon` (SIGTERM) and wait for it.
fn stop_daemon(mut daemon: std::process::Child) {
    crate::monitor_common::kill(daemon.id() as i32, libc::SIGTERM);
    assert!(daemon.wait().unwrap().success());
}

/// A command of the command line on the store of `base`: its status and
/// output.
fn velarx_command(base: &std::path::Path, args: &[&str]) -> (bool, String) {
    let out = std::process::Command::new(worker())
        .arg("--config")
        .arg(base.join("config.toml"))
        .args(args)
        .env("HOME", base.join("home"))
        .env("XDG_RUNTIME_DIR", base.join("run"))
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.success(), text)
}

/// The descriptors a service manager keeps for the daemon (`FDSTORE=1`,
/// `FDSTOREREMOVE=1`) after what it was sent on `manager` so far.
fn fd_store(
    manager: &std::os::unix::net::UnixDatagram,
    store: &mut Vec<(String, std::os::fd::OwnedFd)>,
) {
    manager.set_nonblocking(true).unwrap();
    loop {
        let (state, fds) = match velarx_wire::sdnotify::receive_with_fds(manager) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("the notification socket: {e}"),
        };
        let name = state
            .lines()
            .find_map(|l| l.strip_prefix("FDNAME="))
            .map(str::to_string);
        let lines: Vec<&str> = state.lines().collect();
        if lines.contains(&"FDSTORE=1") {
            store.extend(fds.into_iter().map(|fd| (name.clone().unwrap(), fd)));
        } else if lines.contains(&"FDSTOREREMOVE=1") {
            store.retain(|(n, _)| Some(n) != name.as_ref());
        }
    }
    manager.set_nonblocking(false).unwrap();
}

/// The credentials a lazy pull was made with outlive the engine in the file
/// descriptor store of its service manager (issue: on-demand pulls lose
/// their credentials when the engine restarts).  The manager is faked: it
/// keeps what the engine hands it and passes it to the next engine as
/// systemd does.  An engine started without it has no credentials, one
/// started with it fetches the files with them, and the secret is in no file
/// nor log.
#[tokio::test(flavor = "multi_thread")]
async fn test_the_credentials_of_a_lazy_pull_outlive_the_engine_in_the_fd_store() {
    let (e, _, _) = lazy_env().await;
    let secret = "s3cr3t-of-the-fd-store";
    let creds = format!("alice:{secret}");
    let (front, sent) = password_front(&e.host, &[("test", &creds)]).await;
    let reference = format!("{front}/test:latest");
    let work = tempfile::Builder::new()
        .prefix("fdstore-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let _pause = crate::common::StopPause(work.path().join("state"));
    let ended = tokio::task::spawn_blocking({
        let base = work.path().to_path_buf();
        let (sent, creds) = (sent.clone(), creds.clone());
        move || {
            use std::os::unix::fs::PermissionsExt;
            let (home, run) = (base.join("home"), base.join("run"));
            std::fs::create_dir_all(&home).unwrap();
            std::fs::create_dir_all(&run).unwrap();
            std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(
                base.join("config.toml"),
                format!(
                    "[engine]\nsocket = \"{}\"\n[server]\nstate_dir = \"{}\"\nroot_dir = \"{}\"\n\
                     [storage]\nroot = \"{}\"\n[pull]\nlazy_completers = 0\n",
                    run.join("engine.sock").display(),
                    base.join("state").display(),
                    base.join("root").display(),
                    base.join("storage").display(),
                ),
            )
            .unwrap();
            let manager = crate::daemon_tests::notify_socket(&base);
            let mut store = Vec::new();

            let daemon = start_daemon(&base, &manager, None);
            let (ok, out) = velarx_command(
                &base,
                &[
                    "image",
                    "pull",
                    "--lazy=on-demand",
                    "--tls-verify=false",
                    "--creds",
                    &creds,
                    &reference,
                ],
            );
            assert!(ok, "the lazy pull: {out}");
            fd_store(&manager.1, &mut store);
            stop_daemon(daemon);
            assert_eq!(store.len(), 1, "what the engine keeps");
            assert!(store[0].0.starts_with("velarx-lazy-access."));

            // (an engine the manager does not pass it to has none)
            let daemon = start_daemon(&base, &manager, None);
            let (ok, out) = velarx_command(&base, &["image", "complete", &reference]);
            assert!(!ok && out.contains("credentials"), "{out}");
            stop_daemon(daemon);
            fd_store(&manager.1, &mut store);

            let asked = sent.lock().unwrap().len();
            let daemon = start_daemon(&base, &manager, store.first());
            let (ok, out) = velarx_command(&base, &["image", "complete", &reference]);
            assert!(ok, "the completion with the credentials kept: {out}");
            stop_daemon(daemon);
            assert!(
                sent.lock().unwrap().len() > asked,
                "the files were fetched with the credentials"
            );
            let log = std::fs::read_to_string(base.join("daemon.log")).unwrap();
            assert!(log.contains("are back"), "{log}");
            assert!(!log.contains(secret), "the secret is in the log");
            fd_store(&manager.1, &mut store);
            assert!(store.is_empty(), "the access goes with the last pull");
        }
    })
    .await;
    if let Err(e) = ended {
        let log = std::fs::read_to_string(work.path().join("daemon.log")).unwrap_or_default();
        panic!("{e}\n{log}");
    }
    assert_sent(&sent, "test", &creds);
}
