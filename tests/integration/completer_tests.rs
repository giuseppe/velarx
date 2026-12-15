// SPDX-License-Identifier: Apache-2.0
//! Who owns a lazy pull: the engine service of the store makes it and
//! completes it on a task of its own (`ImageService::serve_pulls`); the
//! engine of a command hands every lazy pull, completion and cancel to it
//! (`ImageService::with_hand_off`).  How a command that waits is served, how
//! a pull is resumed and cancelled.  The process found or started on the
//! engine's socket is the end to end tests'; here a recorder stands for it.

use crate::common::*;
use std::sync::{Arc, Mutex};
use velarx_content::pull::staged::PullState;
use velarx_core::services::{ImageService, PullHandOff, PullOptions, PullResult, TransferStats};
use velarx_proto::lazy::LazyPolicy;
use velarx_registry::auth::RegistryAccess;
use velarx_types::ImageResult;

/// The image service of `e` with `pull` as its `[pull]` settings.
fn service_of(e: &Env, pull: velarx_config::PullConfig) -> ImageService {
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
        ..pull
    })
    .unwrap()
    .with_resolver(client_for(&[&e.host]))
    .with_origin(e.origin.clone())
}

/// The service of `e` as the engine service of the store; with
/// `background` false nothing is completed until a command asks.
fn engine_service(e: &Env, background: bool) -> std::mem::ManuallyDrop<ImageService> {
    let pull = velarx_config::PullConfig {
        lazy_completers: usize::from(background),
        ..Default::default()
    };
    std::mem::ManuallyDrop::new(service_of(e, pull).serve_pulls())
}

/// What the engine of a command asks of "the engine service".
#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl PullHandOff for Recorder {
    async fn pull_lazy(
        &self,
        reference: &str,
        _: velarx_proto::lazy::LazyPolicy,
        _: &PullOptions,
    ) -> ImageResult<PullResult> {
        self.calls.lock().unwrap().push(format!("pull {reference}"));
        Ok(PullResult {
            id: "f".repeat(64),
            stats: TransferStats::default(),
        })
    }
    async fn complete(
        &self,
        id: &str,
        repository: Option<&str>,
        _: &RegistryAccess,
    ) -> ImageResult<TransferStats> {
        let call = match repository {
            Some(r) => format!("complete {id} in {r}"),
            None => format!("complete {id}"),
        };
        self.calls.lock().unwrap().push(call);
        Ok(TransferStats::default())
    }
    async fn cancel(&self, id: &str, _: bool) -> ImageResult<()> {
        self.calls.lock().unwrap().push(format!("cancel {id}"));
        Ok(())
    }
    fn ensure(&self) -> ImageResult<()> {
        self.calls.lock().unwrap().push("ensure".into());
        Ok(())
    }
}

impl Recorder {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

/// The service of `e` as the engine of a command, `recorder` its engine
/// service.
fn command_engine(e: &Env, recorder: &Arc<Recorder>) -> std::mem::ManuallyDrop<ImageService> {
    std::mem::ManuallyDrop::new(service_of(e, Default::default()).with_hand_off(recorder.clone()))
}

async fn pull_lazily(service: &ImageService, e: &Env) -> velarx_core::services::PullResult {
    pull_as(service, e, LazyPolicy::Progressive).await
}

async fn pull_as(
    service: &ImageService,
    e: &Env,
    lazy: LazyPolicy,
) -> velarx_core::services::PullResult {
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    service
        .pull_lazy_with_client(&e.client(), &format!("{}/test:latest", e.host), lazy, tx)
        .await
        .unwrap()
}

async fn lazy_env_published() -> Env {
    let e = env().await;
    e.publish(&[&build_chunked(&sample())], &[ZSTD]);
    e
}

/// The engine of a command makes no lazy pull: it hands it to the engine
/// service, and nothing is staged by it.  An eager pull it makes itself.
#[tokio::test]
async fn the_engine_of_a_command_hands_a_lazy_pull_to_the_service() {
    let e = lazy_env_published().await;
    let recorder = Arc::new(Recorder::default());
    let service = command_engine(&e, &recorder);
    let reference = format!("{}/test:latest", e.host);
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let pulled = service
        .pull_with(
            &reference,
            velarx_proto::lazy::LazyPolicy::Progressive,
            &PullOptions::default(),
            tx.clone(),
        )
        .await
        .unwrap();
    assert_eq!(pulled.id, "f".repeat(64));
    assert_eq!(recorder.take(), [format!("pull {reference}")]);
    assert!(e.area().pulls().is_empty(), "the command staged a pull");
    // (eager: here)
    let eager = service
        .pull_with_client(&e.client(), &reference, tx)
        .await
        .unwrap();
    assert!(service.get(&eager.id).await.is_ok());
    assert!(recorder.take().is_empty());
}

/// The engine service completes a lazy pull in the background, on a task
/// that holds the lease of the pull, and a command that waits for it gets
/// it from that task.
#[tokio::test]
async fn the_service_completes_a_lazy_pull_in_the_background() {
    let e = lazy_env_published().await;
    let service = engine_service(&e, true);
    let pulled = pull_lazily(&service, &e).await;
    // (its task holds the lease from the pull on)
    assert!(e.area().lease_held(&pulled.id));
    service
        .complete_waiting(&pulled.id, RegistryAccess::default())
        .await
        .unwrap();
    assert!(service.get(&pulled.id).await.is_ok());
    assert!(e.area().pulls().is_empty());
    // the files are in the store, linked (no copy), and none is left staged
    assert!(e.store.contains(&vid(b"hello\n")));
    assert!(e.pooled().is_empty());
}

/// A deterministic body of `n` bytes that differs with `seed`.
fn body(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + seed * 17) % 251) as u8).collect()
}

/// An image of four layers with many files: files of one chunk and of
/// several, of different sizes, an empty file, and a layer of 150 small
/// files, which a pull cuts in three groups (a group has at most 64 files,
/// `services/image/lazy.rs`).  The layers, and the contents of its files
/// that have bytes.
fn four_layers() -> (Vec<Built>, Vec<Vec<u8>>) {
    let first = sample();
    let second = vec![
        Item::Dir("opt/"),
        Item::File {
            name: "opt/a",
            data: body(10_000, 1),
            chunk: 4096,
        },
        Item::File {
            name: "opt/b",
            data: b"x".to_vec(),
            chunk: 4096,
        },
        Item::File {
            name: "opt/c",
            data: body(200_000, 2),
            chunk: 32 * 1024,
        },
        Item::File {
            name: "opt/d",
            data: body(70_000, 3),
            chunk: 16 * 1024,
        },
    ];
    let third = vec![
        Item::Dir("srv/"),
        Item::File {
            name: "srv/e",
            data: body(50_000, 4),
            chunk: 8 * 1024,
        },
        Item::File {
            name: "srv/f",
            data: body(5_000, 5),
            chunk: 4096,
        },
        Item::File {
            name: "srv/empty",
            data: vec![],
            chunk: 1,
        },
    ];
    // (names must outlive the items: they are leaked, in a test)
    let many: Vec<Item> = std::iter::once(Item::Dir("var/"))
        .chain((0..150).map(|i| Item::File {
            name: Box::leak(format!("var/f{i:03}").into_boxed_str()),
            data: body(20 + i, 10 + i),
            chunk: 4096,
        }))
        .collect();
    let mut files = Vec::new();
    for items in [&first, &second, &third, &many] {
        for item in items {
            if let Item::File { data, .. } = item {
                if !data.is_empty() {
                    files.push(data.clone());
                }
            }
        }
    }
    let layers = [&first, &second, &third, &many].map(|items| build_chunked(items));
    (layers.into(), files)
}

fn publish_all(e: &Env, layers: &[Built]) {
    let refs: Vec<&Built> = layers.iter().collect();
    e.publish(&refs, &[ZSTD; 4]);
}

/// With `progressive` every file of the image is eventually requested: after
/// the pull is completed in the background the store holds exactly the files
/// of a pull of the whole image (none missing, none extra), every file of
/// every layer among them.
#[tokio::test]
async fn a_progressive_pull_ends_with_every_file_a_full_pull_has() {
    let (layers, files) = four_layers();
    let full = env().await;
    publish_all(&full, &layers);
    full.pull().await.unwrap();
    let whole = full.objects();
    // (a store that has nothing would be equal to one that has nothing)
    assert!(whole.len() >= files.len() - 1, "{} objects", whole.len());

    let e = lazy_env_of(&layers).await;
    let service = engine_service(&e, true);
    let pulled = pull_lazily(&service, &e).await;
    service
        .complete_waiting(&pulled.id, RegistryAccess::default())
        .await
        .unwrap();
    assert!(e.area().pulls().is_empty());
    assert_eq!(
        e.objects(),
        whole,
        "the files of the store differ from a full pull's"
    );
    for data in &files {
        assert!(
            e.store.contains(&vid(data)),
            "a file of {} bytes",
            data.len()
        );
    }
    assert!(e.pooled().is_empty());
}

async fn lazy_env_of(layers: &[Built]) -> Env {
    let e = env().await;
    publish_all(&e, layers);
    e
}

/// A pull whose state cannot be read is a progressive one, for the program
/// ahead of a container as for the window of a layer.
#[tokio::test]
async fn a_pull_whose_state_cannot_be_read_is_progressive() {
    let e = lazy_env_published().await;
    let service = engine_service(&e, false);
    let pulled = pull_as(&service, &e, LazyPolicy::OnDemand).await;
    assert_eq!(service.pull_policy(&pulled.id), LazyPolicy::OnDemand);
    std::fs::write(e.area().image_dir(&pulled.id).join("state.json"), b"?").unwrap();
    assert_eq!(service.pull_policy(&pulled.id), LazyPolicy::Progressive);
}

/// With `on-demand` the files in the staging area are exactly the files that
/// were read, with the window of a miss on (`[pull] lazy_window_files`): one
/// file read is one file staged, and so are two, and the pull is still one
/// nothing completes.
#[tokio::test]
async fn an_on_demand_pull_stages_exactly_the_files_that_were_read() {
    let (layers, files) = four_layers();
    let e = lazy_env_of(&layers).await;
    // (the window of a miss is on: the default `[pull]`)
    let make = || {
        std::mem::ManuallyDrop::new(
            ImageService::new(
                e.db.clone(),
                e.pool(),
                e.staging.clone(),
                velarx_storage::VerityMode::Off,
            )
            .unwrap()
            .with_pull_config(velarx_config::PullConfig {
                lazy_completers: 1,
                worker_path: Some(registry_bin().into()),
                ..Default::default()
            })
            .unwrap()
            .with_resolver(client_for(&[&e.host]))
            .with_origin(e.origin.clone())
            .serve_pulls(),
        )
    };
    let service = make();
    let pulled = pull_as(&service, &e, LazyPolicy::OnDemand).await;
    assert!(e.pooled().is_empty());
    // (`opt/c` and `opt/a` are files of the second layer)
    let layer = layers[1].key();
    let mut read = Vec::new();
    for data in [&files[6], &files[4]] {
        // (the second read is made by a service that starts on the staged
        // pull, as one does after a restart: the window of the layer is
        // read from the state of the pull)
        let service = if read.is_empty() { &service } else { &make() };
        let file = service.fetch_lazy_file(&vid(data), &layer).await.unwrap();
        assert_eq!(&read_file(file), data);
        read.push(vid(data));
        // (what a window would fetch is fetched in the background)
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let mut staged = e.pooled();
        staged.sort();
        let mut wanted = read.clone();
        wanted.sort();
        assert_eq!(staged, wanted, "the files staged are not the files read");
    }
    assert_eq!(
        e.area().state(&pulled.id).unwrap().state,
        PullState::OnDemand
    );
}

/// An `on-demand` pull is nobody's to complete: the service that
/// completes a `progressive` pull on a task of its own leaves it as it is,
/// also when it looks for the pulls nobody completes, until a command asks
/// for the whole image.
#[tokio::test]
async fn the_service_leaves_an_on_demand_pull_alone() {
    let e = lazy_env_published().await;
    let service = engine_service(&e, true);
    let pulled = pull_as(&service, &e, LazyPolicy::OnDemand).await;
    let area = e.area();
    assert!(!area.lease_held(&pulled.id), "a task completes the pull");
    assert_eq!(service.pull_policy(&pulled.id), LazyPolicy::OnDemand);
    service.resume_pulls();
    service.ensure_completer(&pulled.id);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!area.lease_held(&pulled.id));
    assert_eq!(
        area.state(&pulled.id).unwrap().state,
        velarx_content::pull::staged::PullState::OnDemand
    );
    assert!(service.get(&pulled.id).await.is_err(), "it was completed");
    // (no file was fetched: no start set, no profile, no completion)
    assert!(e.pooled().is_empty(), "files were staged: {:?}", e.pooled());
    // (the pull is listed, as one nothing completes)
    let listed = service.pulls().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, velarx_proto::workload::PullState::OnDemand);
    // a command that wants the whole image completes it
    service
        .complete_waiting(&pulled.id, RegistryAccess::default())
        .await
        .unwrap();
    assert!(service.get(&pulled.id).await.is_ok());
    assert!(e.area().pulls().is_empty());
}

/// With no background completion (`lazy_completers` 0) a pull waits for
/// its turn, queued, until a command waits for it.
#[tokio::test]
async fn a_queued_pull_goes_on_when_a_command_waits() {
    let e = lazy_env_published().await;
    let service = engine_service(&e, false);
    let pulled = pull_lazily(&service, &e).await;
    let area = e.area();
    // (the task records the state before it waits: the wait for the lease
    // of a pull nobody completes would end at once)
    assert!(area.lease_held(&pulled.id));
    let stats = service
        .complete_waiting(&pulled.id, RegistryAccess::default())
        .await
        .unwrap();
    assert!(stats.duration_ms < 60_000);
    assert!(service.get(&pulled.id).await.is_ok());
}

/// A lease held by another process (`flock`), let go when it has exited:
/// a lock of a descriptor of this process could outlive its drop in a
/// child that another test forks at that moment (until it execs), and the
/// lease would look held after the release.
struct LeaseHolder {
    child: std::process::Child,
}

impl LeaseHolder {
    fn hold(lease: &std::path::Path) -> Self {
        use std::io::BufRead;
        let mut child = std::process::Command::new("flock")
            .args(["--exclusive", "--nonblock"])
            .arg(lease)
            .args(["sh", "-c", "echo held; read -r x; exit 0"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("flock(1)");
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "held", "the lease was not taken");
        Self { child }
    }

    /// Let it go: the holder and its shell have exited when this returns.
    fn release(mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

/// After a reboot, a kill or a crash the engine service takes over the
/// pulls nobody completes; not a pull that stopped on an error, that waits
/// for credentials, that was cancelled, nor one another process completes.
/// The engine of a command starts the service when there is such a pull.
#[tokio::test]
async fn pulls_nobody_completes_are_resumed() {
    let e = lazy_env_published().await;
    let caller = std::mem::ManuallyDrop::new(service_of(&e, Default::default()));
    let pulled = pull_lazily(&caller, &e).await;
    let area = e.area();
    let recorder = Arc::new(Recorder::default());
    let command = command_engine(&e, &recorder);
    // another process completes it (its lease is held): left alone
    let held = LeaseHolder::hold(&area.image_dir(&pulled.id).join("lease"));
    command.resume_pulls();
    assert!(recorder.take().is_empty());
    let service = engine_service(&e, false);
    service.resume_pulls();
    assert!(!service
        .pulls()
        .await
        .unwrap()
        .iter()
        .any(|p| p.state == velarx_proto::workload::PullState::Running));
    held.release();
    // nobody: the command starts the service, the service takes it
    command.resume_pulls();
    assert_eq!(recorder.take(), ["ensure"]);
    service.resume_pulls();
    assert!(area.lease_held(&pulled.id));
    let stopped = service.cancel_pull(&pulled.id, false).await;
    assert!(stopped.is_ok(), "{stopped:?}");
    let (wait, id) = (area.clone(), pulled.id.clone());
    tokio::task::spawn_blocking(move || wait.wait_for_completer(&id))
        .await
        .unwrap()
        .unwrap();
    // an error that retrying cannot mend, credentials, a cancellation
    let pulled = pull_lazily(&caller, &e).await;
    for state in [
        PullState::Failed {
            reason: "the layer is not what its table says".into(),
            contradicted: true,
        },
        PullState::NeedsCredentials,
        PullState::Cancelled,
    ] {
        area.set_state(&pulled.id, state, None).unwrap();
        command.resume_pulls();
        service.resume_pulls();
        assert!(recorder.take().is_empty());
        assert!(!area.lease_held(&pulled.id));
    }
    // (a cancelled pull nobody completes is gone from the list, and its
    // staging with it)
    assert!(service.pulls().await.unwrap().is_empty());
    let pulled = pull_lazily(&caller, &e).await;
    area.set_state(
        &pulled.id,
        PullState::Failed {
            reason: "blob gone".into(),
            contradicted: false,
        },
        None,
    )
    .unwrap();
    let listed = service.pulls().await.unwrap();
    assert_eq!(
        (listed[0].state.word(), listed[0].error.as_deref()),
        ("failed", Some("blob gone"))
    );
}

/// The engine of a command hands what a waiting command asks, and the
/// cancel of a pull the service completes, to the service.
#[tokio::test]
async fn the_engine_of_a_command_hands_completions_and_cancels_to_the_service() {
    let e = lazy_env_published().await;
    let caller = std::mem::ManuallyDrop::new(service_of(&e, Default::default()));
    let pulled = pull_lazily(&caller, &e).await;
    let recorder = Arc::new(Recorder::default());
    let command = command_engine(&e, &recorder);
    command
        .complete_waiting(&pulled.id, RegistryAccess::default())
        .await
        .unwrap();
    assert_eq!(recorder.take(), [format!("complete {}", pulled.id)]);
    let held = LeaseHolder::hold(&e.area().image_dir(&pulled.id).join("lease"));
    command.cancel_pull(&pulled.id, false).await.unwrap();
    assert_eq!(recorder.take(), [format!("cancel {}", pulled.id)]);
    // (the service cancels it: this engine wrote nothing)
    assert_ne!(
        e.area().state(&pulled.id).unwrap().state,
        PullState::Cancelled
    );
    held.release();
    // nobody completes it: cancelled here, its staging gone at once
    command.cancel_pull(&pulled.id, false).await.unwrap();
    assert!(recorder.take().is_empty());
    assert!(e.area().pulls().is_empty());
}

/// The cancel of a pull asks whether a container uses it, and marks it, with
/// the lock of the store held exclusive, as the removal of an image does: a
/// container made on the pull refuses it (nothing is marked), and a create
/// that holds the store (shared, from its look at the pull to its row) makes
/// the cancel wait.
#[tokio::test]
async fn the_cancel_of_a_pull_is_asked_and_marked_under_the_store_lock() {
    let e = lazy_env_published().await;
    let service = Arc::new(service_of(&e, Default::default()));
    let pulled = pull_lazily(&service, &e).await;
    e.db.insert_container(&velarx_db::ContainerRecord {
        id: "c1".into(),
        name: Some("c1".into()),
        image_id: pulled.id.clone(),
        config: "{}".into(),
        created_at: "now".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    let refused = service.cancel_pull(&pulled.id, false).await;
    assert!(
        matches!(&refused, Err(velarx_types::ImageError::Storage(why)) if why.contains("in use by the container c1")),
        "{refused:?}"
    );
    assert_ne!(
        e.area().state(&pulled.id).unwrap().state,
        PullState::Cancelled
    );
    e.db.delete_container("c1").await.unwrap();
    // (a create holds the store shared: the cancel waits for it)
    let create = velarx_storage::StorageLock::shared(
        &velarx_storage::StorageLock::path_of_staging(&e.staging),
    )
    .await
    .unwrap();
    let cancel = {
        let (service, id) = (service.clone(), pulled.id.clone());
        tokio::spawn(async move { service.cancel_pull(&id, false).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !cancel.is_finished(),
        "the cancel did not wait for the store"
    );
    assert_ne!(
        e.area().state(&pulled.id).unwrap().state,
        PullState::Cancelled
    );
    drop(create);
    cancel.await.unwrap().unwrap();
}

/// The completion stopped on an error: the command that waits is told why.
#[tokio::test]
async fn a_command_that_waits_is_told_why_the_completion_stopped() {
    let e = lazy_env_published().await;
    // a table that lies about a file: the completion cannot finish
    let service = engine_service(&e, false);
    let pulled = pull_lazily(&service, &e).await;
    let key = e.area().layer_keys().remove(0);
    let toc_of =
        |data: &[u8]| velarx_storage::toc_value(&velarx_storage::to_toc(&vid(data)).unwrap());
    let (real, forged) = (toc_of(b"hello\n"), toc_of(b"not hello"));
    let toc = serde_json::to_string(&staged_toc(&e.area().layer(&key).unwrap().unwrap())).unwrap();
    let forged = toc.replacen(&real, &forged, 1);
    restage_toc(&e, &key, &serde_json::from_str(&forged).unwrap());
    let err = service
        .complete_waiting(&pulled.id, RegistryAccess::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("failed"), "{err}");
    let listed = service.pulls().await.unwrap();
    assert_eq!(listed[0].state.word(), "failed");
    assert!(listed[0].error.is_some());
    assert!(service.get(&pulled.id).await.is_err());
}

/// Another process completes the pull and stops on a refused layer: the
/// command that waits for it is told the class of the failure, not only
/// its text.
#[tokio::test]
async fn a_command_that_waits_for_another_process_is_told_a_refused_layer() {
    let e = lazy_env_published().await;
    let caller = std::mem::ManuallyDrop::new(service_of(&e, Default::default()));
    let pulled = pull_lazily(&caller, &e).await;
    let area = e.area();
    let failed = |contradicted| PullState::Failed {
        reason: "the table differs".into(),
        contradicted,
    };
    for contradicted in [true, false] {
        // (stopped: the waiter queues it again and waits for the other
        // process, which records the failure and lets the lease go)
        area.set_state(&pulled.id, failed(contradicted), None)
            .unwrap();
        let held = LeaseHolder::hold(&area.image_dir(&pulled.id).join("lease"));
        let mut waiter =
            std::pin::pin!(caller.complete_waiting(&pulled.id, RegistryAccess::default()));
        // (its first step queues the pull and finds the lease held)
        assert!(futures::poll!(&mut waiter).is_pending());
        assert_eq!(area.state(&pulled.id).unwrap().state, PullState::Queued);
        area.set_state(&pulled.id, failed(contradicted), None)
            .unwrap();
        held.release();
        let err = waiter.await.unwrap_err();
        assert_eq!(
            matches!(err, velarx_types::ImageError::Contradicted(_)),
            contradicted,
            "{err}"
        );
        let shown = match contradicted {
            true => "the layer is refused: the table differs",
            false => "the table differs",
        };
        if contradicted {
            assert_eq!(err.to_string(), shown);
        }
        let listed = caller.pulls().await.unwrap();
        assert_eq!(listed[0].error.as_deref(), Some(shown));
    }
}

/// Cancelling a pull the service completes stops its task: the lease is
/// let go, the state says cancelled, and the staging goes with the next
/// look at the pulls.
#[tokio::test]
async fn cancelling_a_pull_stops_its_completion() {
    let e = lazy_env_published().await;
    let service = engine_service(&e, false);
    let pulled = pull_lazily(&service, &e).await;
    let area = e.area();
    assert!(area.lease_held(&pulled.id));
    service
        .cancel_pull(&format!("{}/test:latest", e.host), false)
        .await
        .unwrap();
    assert_eq!(area.state(&pulled.id).unwrap().state, PullState::Cancelled);
    let (wait, id) = (area.clone(), pulled.id.clone());
    tokio::task::spawn_blocking(move || wait.wait_for_completer(&id))
        .await
        .unwrap()
        .unwrap();
    assert!(service.pulls().await.unwrap().is_empty());
    assert!(area.pulls().is_empty());
}

/// What a command's engine hands the service with credentials is the pull it
/// selected, and the repository they are for: not the tag, which another
/// pull may move before the service resolves it.
#[tokio::test]
async fn the_engine_of_a_command_hands_the_pull_it_selected_with_credentials() {
    let e = lazy_env_published().await;
    let caller = std::mem::ManuallyDrop::new(service_of(&e, Default::default()));
    let first = pull_lazily(&caller, &e).await;
    let other = build_chunked(&[Item::File {
        name: "other",
        data: b"another image\n".to_vec(),
        chunk: 4096,
    }]);
    publish_arch(&e.reg, &[&other], &[ZSTD], "amd64", "latest");
    let moved = pull_lazily(&caller, &e).await;
    assert_ne!(first.id, moved.id);
    let recorder = Arc::new(Recorder::default());
    let command = command_engine(&e, &recorder);
    command
        .complete_image_with(&first.id, alice())
        .await
        .unwrap();
    assert_eq!(
        recorder.take(),
        [format!("complete {} in {}/test", first.id, e.host)]
    );
}

/// The pull a command selected stays the one it completes when another pull
/// takes the tag between the selection and the completion.
#[tokio::test]
async fn a_pull_selected_by_its_tag_is_completed_when_the_tag_moves() {
    let e = lazy_env_published().await;
    let caller = std::mem::ManuallyDrop::new(service_of(&e, Default::default()));
    let first = pull_lazily(&caller, &e).await;
    let name = format!("{}/test:latest", e.host);
    let (id, repository) = caller.pinned_pull(&name, None, &alice()).unwrap().unwrap();
    assert_eq!(id, first.id);
    assert_eq!(
        repository.as_deref(),
        Some(format!("{}/test", e.host).as_str())
    );
    let other = build_chunked(&[Item::File {
        name: "other",
        data: b"another image\n".to_vec(),
        chunk: 4096,
    }]);
    publish_arch(&e.reg, &[&other], &[ZSTD], "amd64", "latest");
    let moved = pull_lazily(&caller, &e).await;
    assert_ne!(first.id, moved.id);
    caller
        .complete_image_in(&id, repository.as_deref(), alice())
        .await
        .unwrap();
    assert!(caller.get(&first.id).await.is_ok());
    assert!(caller.pulling(&moved.id).is_some());
}

/// What the service does with an id and the repository a command sent, for a
/// pull known under two repositories and with credentials: the repository
/// is the command's, the id names none.
#[tokio::test]
async fn a_command_that_names_the_repository_completes_a_pull_of_two() {
    let e = lazy_env_published().await;
    let caller = std::mem::ManuallyDrop::new(service_of(&e, Default::default()));
    let first = pull_lazily(&caller, &e).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let second = caller
        .pull_lazy_with_client(
            &e.client(),
            &format!("{}/test2:latest", e.host),
            LazyPolicy::Progressive,
            tx,
        )
        .await
        .unwrap();
    assert_eq!(first.id, second.id);
    // (no repository: an id names none of the two)
    let err = caller.pinned_pull(&first.id, None, &alice()).unwrap_err();
    assert!(matches!(err, velarx_types::ImageError::Invalid(_)), "{err}");
    let repository = format!("{}/test", e.host);
    let (id, named) = caller
        .pinned_pull(&first.id, Some(&repository), &alice())
        .unwrap()
        .unwrap();
    assert_eq!(id, first.id);
    assert_eq!(named.as_deref(), Some(repository.as_str()));
    caller
        .complete_image_in(&id, named.as_deref(), alice())
        .await
        .unwrap();
    assert!(caller.get(&first.id).await.is_ok());
}

/// An index of `e` that has an image of each of `archs`: its digest.
fn publish_index(e: &Env, archs: &[&str]) -> velarx_types::digest::Digest {
    let layer = build_chunked(&sample());
    let manifests: Vec<_> = archs
        .iter()
        .map(|arch| {
            let manifest = publish_arch(&e.reg, &[&layer], &[ZSTD], arch, "*");
            serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest, "size": 1,
                "platform": {"os": "linux", "architecture": arch},
            })
        })
        .collect();
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": manifests,
    })
    .to_string();
    let digest = sha(index.as_bytes());
    e.reg
        .blobs
        .lock()
        .unwrap()
        .insert(format!("manifest:{digest}"), index.into_bytes());
    digest
}

async fn pull_platform(service: &ImageService, name: &str, platform: &str) -> PullResult {
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let options = PullOptions {
        platform: Some(platform.into()),
        ..Default::default()
    };
    service
        .pull_with(name, LazyPolicy::Progressive, &options, tx)
        .await
        .unwrap()
}

fn alice() -> RegistryAccess {
    RegistryAccess {
        creds: Some(velarx_registry::Credentials::parse_creds("alice:secret").unwrap()),
        ..Default::default()
    }
}

/// A pull by the digest of an index is known by that digest, not by the one
/// of its manifest: the credentials are for that repository.
#[tokio::test]
async fn the_engine_of_a_command_hands_a_pull_by_an_index_digest_with_its_repository() {
    let e = env().await;
    let digest = publish_index(&e, &["amd64"]);
    let caller = std::mem::ManuallyDrop::new(service_of(&e, Default::default()));
    let name = format!("{}/test@{digest}", e.host);
    let pulled = pull_platform(&caller, &name, "linux/amd64").await;
    let recorder = Arc::new(Recorder::default());
    let command = command_engine(&e, &recorder);
    command.complete_image_with(&name, alice()).await.unwrap();
    assert_eq!(
        recorder.take(),
        [format!("complete {} in {}/test", pulled.id, e.host)]
    );
}

/// Two platforms of one index, pulled by its digest, are two pulls of one
/// name: a command that completes the older by its id has that one
/// completed, not the newer.
#[tokio::test]
async fn the_engine_of_a_command_hands_the_older_platform_of_an_index_by_its_id() {
    let e = env().await;
    let digest = publish_index(&e, &["amd64", "arm64"]);
    let caller = std::mem::ManuallyDrop::new(service_of(&e, Default::default()));
    let name = format!("{}/test@{digest}", e.host);
    let older = pull_platform(&caller, &name, "linux/amd64").await;
    let newer = pull_platform(&caller, &name, "linux/arm64").await;
    assert_ne!(older.id, newer.id);
    let recorder = Arc::new(Recorder::default());
    let command = command_engine(&e, &recorder);
    command
        .complete_image_with(&older.id, alice())
        .await
        .unwrap();
    assert_eq!(
        recorder.take(),
        [format!("complete {} in {}/test", older.id, e.host)]
    );
    // (what the service does with it)
    let repository = format!("{}/test", e.host);
    caller
        .complete_image_in(&older.id, Some(&repository), alice())
        .await
        .unwrap();
    assert!(caller.get(&older.id).await.is_ok());
    assert!(caller.pulling(&newer.id).is_some());
}

/// The repository the credentials are for is one the pull is known under:
/// not another, which would have them kept for the one it has.
#[tokio::test]
async fn the_credentials_are_for_a_repository_of_the_pull() {
    let e = lazy_env_published().await;
    let caller = std::mem::ManuallyDrop::new(service_of(&e, Default::default()));
    let pulled = pull_lazily(&caller, &e).await;
    let err = caller
        .complete_image_in(&pulled.id, Some("example.com/other"), alice())
        .await
        .unwrap_err();
    assert!(matches!(err, velarx_types::ImageError::Invalid(_)), "{err}");
    assert!(caller.pulling(&pulled.id).is_some());
}
