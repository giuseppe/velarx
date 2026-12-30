// SPDX-License-Identifier: Apache-2.0
//! The tests of the engine's side of a pull through fetchers: the fake fetchers and what they share.

mod eager;
mod probe;
mod staging;
mod walk;

use super::staged_file::{check_staged, is_named_by};
use super::*;
use crate::activation::Limits;
use crate::fetcher::fetch::{
    EventKind, FetchEvent as Event, FetcherError, NotLazy, Parts, Probed, TocSource, Urgency,
    MAX_FDS, MAX_HINTS,
};
use crate::pull::chunked::Intake;
use crate::pull::session::Session;
use crate::serve_fetch::{Described, LocalFetcher, Out, Scope, StagingFetcher};
use crate::stager::staged_rel;
use async_trait::async_trait;
use rustix::fs::{FlockOperation, Mode, OFlags};
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use velarx_proto::transfer::{Failure, FailureClass};
use velarx_storage::Toc;
use velarx_types::{ImageError, OciDescriptor};

/// A fetcher that does not have the method of a call is a fetcher that
/// does not have what it gives: the walk goes to the next one.
#[test]
fn a_fetcher_without_the_method_is_unavailable() {
    let e = fetcher_error("late", CallError::NoMethod);
    assert!(matches!(
        e,
        ImageError::Transfer { failure, .. } if failure.class == FailureClass::Unavailable
    ));
}

/// A call whose future is dropped before its replies came (a pull that
/// ends while one of its layers probes) leaves the connection usable:
/// the next call reads and drops what was left, and is answered.
#[tokio::test]
async fn a_dropped_call_leaves_the_connection_usable() {
    let f = LocalFetcher::start(Arc::new(Stages), Limits::default()).unwrap();
    let mut conn = FetchConn::new(f.connect().unwrap()).unwrap();
    conn.open(Scoping::bare(TEST_IDLE)).await.unwrap();
    // (dropped before any reply is read)
    let call = conn.get_file(
        crate::fetcher::fetch::FileKind::Manifest,
        Some("latest"),
        100,
    );
    let polled = futures::FutureExt::now_or_never(Box::pin(call));
    assert!(polled.is_none(), "the reply came at once");
    let info = conn.get_info().await.unwrap();
    assert_eq!(info.proto, crate::fetcher::fetch::PROTO);
}

/// A fetcher is handed only the bytes of the chunks it may reuse, in a
/// file of the engine, read-only: never the file of the store they are
/// in.
#[test]
fn the_reuse_hints_hand_only_the_chunks() {
    use std::os::unix::fs::FileExt;
    let (store, staging) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let object = store.path().join("object");
    std::fs::write(&object, b"0123456789abcdefghij").unwrap();
    let (from, dir) = (
        File::open(&object).unwrap(),
        File::open(staging.path()).unwrap(),
    );
    let mut reuse = Reuses::default();
    reuse
        .hint(&dir, "sha256:f", "sha256:c1".into(), &from, (2, 3))
        .unwrap();
    reuse
        .hint(&dir, "sha256:f", "sha256:c2".into(), &from, (10, 4))
        .unwrap();
    let reuse = reuse.sealed().unwrap();
    let (hints, fds) = reuse.of(&["sha256:f".to_string()]).unwrap();
    assert_eq!(fds.len(), 1);
    let file = File::from(fds.into_iter().next().unwrap());
    assert_eq!(file.metadata().unwrap().len(), 7, "only the chunks");
    let mut got = vec![0u8; 4];
    file.read_exact_at(&mut got, hints[1].offset).unwrap();
    assert_eq!(&got, b"abcd");
    assert!(file.write_at(b"x", 0).is_err(), "read-only");
    // (nothing of it is named in the staging)
    assert_eq!(std::fs::read_dir(staging.path()).unwrap().count(), 0);
    // a file with no hints is given no descriptor
    assert!(reuse.of(&["sha256:g".to_string()]).unwrap().1.is_empty());
}

/// The files are batched so that a fetch names every chunk of the store it
/// may (a fetcher refuses a call with more than MAX_HINTS); only a file that
/// alone has more has some of its chunks left out.
#[test]
fn a_batch_has_no_more_reuse_hints_than_a_fetch_takes() {
    let (store, staging) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let object = store.path().join("object");
    std::fs::write(&object, b"0").unwrap();
    let (from, dir) = (
        File::open(&object).unwrap(),
        File::open(staging.path()).unwrap(),
    );
    let mut reuse = Reuses::default();
    let mut add = |key: &str, chunks: usize| {
        for _ in 0..chunks {
            reuse
                .hint(&dir, key, "sha256:c".into(), &from, (0, 1))
                .unwrap();
        }
    };
    let third = MAX_HINTS / 3 + 1;
    for key in ["a", "b", "c"] {
        add(key, third);
    }
    add("big", MAX_HINTS + 1);
    let reuse = reuse.sealed().unwrap();
    let keys: Vec<String> = ["a", "b", "c", "none", "big", "last"]
        .map(String::from)
        .into();
    let batches = reuse.batches(&keys, 4096);
    assert_eq!(
        batches,
        [&["a", "b"][..], &["c", "none"], &["big"], &["last"]]
    );
    let hints: Vec<usize> = batches
        .iter()
        .map(|b| reuse.of(b).unwrap().0.len())
        .collect();
    assert_eq!(hints, [2 * third, third, MAX_HINTS, 0]);
    // (and no more files than a call takes)
    assert_eq!(reuse.batches(&keys, 1).len(), keys.len());
}

/// A fetcher that has the tables of the layers `has` (as `unpack`, which
/// needs no file), says nothing of the others but `none`, and refuses a
/// probe when `refuse`.
struct Probes {
    has: Vec<u32>,
    refuse: bool,
    /// What it says of the layers it has not
    reason: NotLazy,
}

#[async_trait]
impl StagingFetcher for Probes {
    fn described(&self) -> Described {
        Described {
            name: "probed".into(),
            capabilities: Vec::new(),
            max_objects: 8,
        }
    }

    async fn probe(
        &self,
        _scope: &Scope,
        layers: Vec<Blob>,
        _: (bool, Parts),
        out: &Out<Probed>,
    ) -> Result<(), FetcherError> {
        if self.refuse {
            return Err(FetcherError::InvalidArgument {
                reason: "no".into(),
            });
        }
        for (at, blob) in layers.iter().enumerate() {
            // (the layers of the manifest below are named by their position)
            let wanted = u32::from_str_radix(&blob.digest[7..], 16).unwrap();
            let has = self.has.contains(&wanted);
            let reply = Probed {
                layer: at as u32,
                toc: if has {
                    TocSource::Unpack
                } else {
                    TocSource::None
                },
                not_lazy: (!has).then_some(self.reason),
                toc_file: None,
                tarsplit_file: None,
            };
            if out.send(reply).await.is_err() {
                break;
            }
        }
        Ok(())
    }
}

/// A manifest of four layers, whose digests are their numbers.
fn manifest() -> Vec<u8> {
    let layers: Vec<String> = (0..4)
        .map(|i| {
            format!(
                r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:{i:064x}","size":1}}"#
            )
        })
        .collect();
    format!(
        r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","size":2}},"layers":[{}]}}"#,
        layers.join(",")
    )
    .into_bytes()
}

fn local(has: &[u32], refuse: bool) -> LocalFetcher {
    local_saying(has, refuse, NotLazy::Unreachable)
}

fn local_saying(has: &[u32], refuse: bool, reason: NotLazy) -> LocalFetcher {
    let api = Arc::new(Probes {
        has: has.to_vec(),
        refuse,
        reason,
    });
    LocalFetcher::start(api, Limits::default()).unwrap()
}

async fn pull(before: &[(&str, &LocalFetcher)], end: &LocalFetcher) -> Arc<StagedFetch> {
    let links = before
        .iter()
        .map(|(name, f)| Link {
            name: name.to_string(),
            conn: FetchConn::new(f.connect().unwrap()).unwrap(),
            idle: TEST_IDLE,
        })
        .collect();
    let staging = tempfile::tempdir().unwrap();
    StagedFetch::open(
        (
            links,
            Some((FetchConn::new(end.connect().unwrap()).unwrap(), TEST_IDLE)),
            Vec::new(),
        ),
        staging.path(),
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap()
}

/// A fetcher that counts the scopes it is given, and fails the first
/// `.1` of them.
struct Opens(Arc<std::sync::atomic::AtomicUsize>, usize, Probes);

fn opens(fails: usize, has: &[u32]) -> (Arc<std::sync::atomic::AtomicUsize>, LocalFetcher) {
    let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let probes = Probes {
        has: has.to_vec(),
        refuse: false,
        reason: NotLazy::Unreachable,
    };
    let api = Arc::new(Opens(opened.clone(), fails, probes));
    (opened, LocalFetcher::start(api, Limits::default()).unwrap())
}

#[async_trait]
impl StagingFetcher for Opens {
    fn described(&self) -> Described {
        self.2.described()
    }

    async fn opened(&self, _scope: &Scope) -> Result<(), FetcherError> {
        if self.0.fetch_add(1, Ordering::SeqCst) < self.1 {
            return Err(FetcherError::unavailable("not now"));
        }
        Ok(())
    }

    async fn probe(
        &self,
        scope: &Scope,
        layers: Vec<Blob>,
        asked: (bool, Parts),
        out: &Out<Probed>,
    ) -> Result<(), FetcherError> {
        self.2.probe(scope, layers, asked, out).await
    }
}

/// Stage each file of `call` where the contract has it, with the bytes
/// its name says (`wrong`: other bytes).
async fn stage_all(
    layer: &crate::serve_fetch::LayerScope,
    call: &crate::serve_fetch::FetchCall,
    out: &Out<Event>,
    wrong: bool,
) -> Result<(), FetcherError> {
    stage_names(layer, call, wrong)?;
    say_staged(call, out).await
}

/// [`stage_all`] without saying so.
fn stage_names(
    layer: &crate::serve_fetch::LayerScope,
    call: &crate::serve_fetch::FetchCall,
    wrong: bool,
) -> Result<(), FetcherError> {
    use std::io::Write;
    let failed = |e: rustix::io::Errno| FetcherError::failed(e.to_string());
    for name in &call.objects {
        let rel = crate::stager::staged_rel(name).unwrap();
        let (dir, _) = rel.rsplit_once('/').unwrap();
        for part in ["files", dir] {
            match rustix::fs::mkdirat(&layer.staging, part, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(failed(e)),
            }
        }
        let file = rustix::fs::openat(
            &layer.staging,
            rel.as_str(),
            OFlags::CREATE | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(failed)?;
        // (what the name says it is)
        let body = (0..=255u8)
            .map(body_of)
            .find(|b| &key_text(b) == name)
            .unwrap_or_default();
        let body = if wrong { b"not it".to_vec() } else { body };
        std::fs::File::from(file)
            .write_all(&body)
            .map_err(|e| FetcherError::failed(e.to_string()))?;
    }
    Ok(())
}

/// The bytes of the test file `n`, and its key: the hash of them.
fn body_of(n: u8) -> Vec<u8> {
    vec![n; 5]
}

fn key_text(body: &[u8]) -> String {
    Digest::of(velarx_types::digest::Algorithm::Sha256, body).to_string()
}

fn key_of(n: u8) -> String {
    key_text(&body_of(n))
}

/// Say that every file of `call` is staged.
async fn say_staged(
    call: &crate::serve_fetch::FetchCall,
    out: &Out<Event>,
) -> Result<(), FetcherError> {
    let staged = Event {
        objects: (0..call.objects.len() as u32).collect(),
        ..Event::of(EventKind::Staged)
    };
    out.send(staged)
        .await
        .map_err(|_| FetcherError::failed("gone"))
}

/// A store that has nothing: no staged file was taken by a commit.
fn nothing_committed() -> Committed {
    Arc::new(|_| false)
}

fn described_for_tests() -> Described {
    Described {
        name: "stages".into(),
        capabilities: Vec::new(),
        max_objects: 8,
    }
}

/// A fetcher that stages every file it is asked for as an empty file
/// named after it, in the staging directory it was told of.
struct Stages;

#[async_trait]
impl StagingFetcher for Stages {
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
        stage_all(layer, &call, out, false).await
    }
}

/// A fetcher whose first fetch fails (a peer that was away) and the
/// next ones stage; the number of fetches it was asked for.
#[derive(Default)]
struct Flaky(std::sync::atomic::AtomicUsize);

#[async_trait]
impl StagingFetcher for Flaky {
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
        if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            return Err(FetcherError::failed("away"));
        }
        stage_all(layer, &call, out, false).await
    }
}

/// The table as a layer has it: its JSON compressed.
fn toc_z(toc: &Toc) -> Vec<u8> {
    zstd::bulk::compress(&serde_json::to_vec(toc).unwrap(), 1).unwrap()
}

fn layer_and_toc() -> (OciDescriptor, Toc) {
    let desc: OciDescriptor = serde_json::from_str(
        r#"{"mediaType":"application/vnd.oci.image.layer.v1.tar+zstd","digest":"sha256:5555555555555555555555555555555555555555555555555555555555555555","size":1}"#,
    )
    .unwrap();
    let toc = Toc {
        version: 1,
        entries: Vec::new(),
        tar_split_digest: None,
    };
    (desc, toc)
}

async fn walk_of(
    before: Vec<(&str, Arc<dyn StagingFetcher>)>,
    end: Arc<dyn StagingFetcher>,
    root: &Path,
) -> (Arc<StagedFetch>, Vec<LocalFetcher>) {
    walk_idle(before, end, root, TEST_IDLE).await
}

/// [`walk_of`], the fetchers of `before` silent for at most `idle`.
async fn walk_idle(
    before: Vec<(&str, Arc<dyn StagingFetcher>)>,
    end: Arc<dyn StagingFetcher>,
    root: &Path,
    idle: std::time::Duration,
) -> (Arc<StagedFetch>, Vec<LocalFetcher>) {
    let mut keep = Vec::new();
    let mut links = Vec::new();
    for (name, api) in before {
        let f = LocalFetcher::start(api, Limits::default()).unwrap();
        links.push(Link {
            name: name.into(),
            conn: FetchConn::new(f.connect().unwrap()).unwrap(),
            idle,
        });
        keep.push(f);
    }
    let registry = LocalFetcher::start(end, Limits::default()).unwrap();
    let staged = StagedFetch::open(
        (
            links,
            Some((
                FetchConn::new(registry.connect().unwrap()).unwrap(),
                TEST_IDLE,
            )),
            Vec::new(),
        ),
        root,
        false,
        ("localhost/a", true),
        Some(b"{}"),
        &manifest(),
    )
    .await
    .unwrap();
    keep.push(registry);
    (staged, keep)
}

/// A file in memory that holds `bytes`.
fn in_memory(bytes: &[u8]) -> OwnedFd {
    use std::io::Write;
    let fd = rustix::fs::memfd_create(
        "file",
        rustix::fs::MemfdFlags::CLOEXEC | rustix::fs::MemfdFlags::ALLOW_SEALING,
    )
    .unwrap();
    File::from(fd.try_clone().unwrap())
        .write_all(bytes)
        .unwrap();
    fd
}
