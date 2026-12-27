// SPDX-License-Identifier: Apache-2.0
//! The cases of a store of several engines (`velarx_graph::conformance::tenants`)
//! for the composefs driver, served by threads of this process.  No case
//! mounts anything: the driver is made on a scratch directory and the image
//! server it names is never started.

use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use velarx_core::storage_driver::{ComposefsDriver, ComposefsOptions, FsServer};
use velarx_db::Database;
use velarx_graph::conformance::tenants::{self, Store};
use velarx_storage::{FileStore, VerityMode};

/// A store of `tenants` tenants served from a scratch directory.
fn store(tenants: usize) -> Store {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let db = rt.block_on(Database::open(dir.path().join("db"))).unwrap();
    let files = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
    let server = FsServer::new(
        "/nonexistent/velarx-monitor".into(),
        dir.path().join("run"),
        Arc::new(velarx_config::Config::default()),
    );
    let driver = Arc::new(ComposefsDriver::new(
        db,
        files,
        dir.path().join("staging"),
        VerityMode::Off,
        ComposefsOptions::new(server),
    ));
    let state = dir.path().join("serve");
    Store::in_process(driver, &state, tenants, (dir, rt))
}

macro_rules! cases {
    ($store:expr; $($case:ident,)*) => {
        $(
            #[test]
            fn $case() {
                velarx_graph::conformance::tenants::$case(&$store);
            }
        )*
    };
}

mod one_tenant {
    use super::*;
    velarx_graph::tenant_conformance_suite_with!(cases; store(1));
}

mod several_tenants {
    use super::*;
    velarx_graph::tenant_conformance_suite_with!(cases; store(8));
}

/// A driver whose `put` stops where a store that is killed inside it would:
/// before it links anything (1), or after it linked everything (2).
struct Dying {
    inner: Arc<dyn velarx_graph::StorageDriver>,
    at: AtomicU8,
}

velarx_graph::forward_storage_driver! {
    impl LayerStore for Dying {
        inner: inner;
        forward: [name graph_name capabilities status sync holds_object has_layers repair remake_staged verify_staged commit_staged open_object remove_image image_files image_view leftovers open_file open_additional holds profile check_files enable_verity staged_images measure_layers probe_verity mountable remove_files sweep check collect destroy lock_unused_layers usage];
        fn put(&self, put: BorrowedFd<'_>, layers: &[velarx_graph::NewLayer]) -> velarx_graph::DriverResult<()> {
            let died = |what: &str| velarx_graph::DriverError::storage("dying", format!("died {what} the link"));
            match self.at.swap(0, Ordering::Relaxed) {
                1 => Err(died("before")),
                2 => {
                    self.inner.put(put, layers)?;
                    Err(died("after"))
                }
                _ => self.inner.put(put, layers),
            }
        }
    }
}

velarx_graph::forward_storage_driver! {
    impl ContainerRoots for Dying {
        inner: inner;
        forward: [graph_data image_volume_create roots writable_create writable_paths writable_root writable_size writable_remove writable_exists];
    }
}

/// A store of two tenants whose first `put` of the next call dies at `at`.
fn dying(at: u8) -> (Store, Arc<Dying>) {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let db = rt.block_on(Database::open(dir.path().join("db"))).unwrap();
    let files = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
    let server = FsServer::new(
        "/nonexistent/velarx-monitor".into(),
        dir.path().join("run"),
        Arc::new(velarx_config::Config::default()),
    );
    let inner = Arc::new(ComposefsDriver::new(
        db,
        files,
        dir.path().join("staging"),
        VerityMode::Off,
        ComposefsOptions::new(server),
    ));
    let driver = Arc::new(Dying {
        inner,
        at: AtomicU8::new(at),
    });
    let state = dir.path().join("serve");
    (
        Store::in_process(driver.clone(), &state, 8, (dir, rt)),
        driver,
    )
}

/// An engine whose store dies in a `put`, after it wrote what it was about
/// to put in its journal, loses nothing it had and takes nothing from the
/// other engine; what it was putting stays until it declares, and goes then.
#[test]
fn a_put_that_dies_leaves_a_journal_and_the_store_in_order() {
    for at in [1, 2] {
        let (store, driver) = dying(0);
        let (a, b) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
        let kept = tenants::put_object(&a, b"committed");
        tenants::sweep(&a, &[&kept]);
        let other = tenants::put_object(&b, b"other engine");
        tenants::sweep(&b, &[&other]);
        driver.at.store(at, Ordering::Relaxed);
        tenants::try_put_object(&a, b"never recorded").expect_err("the put did not die");
        let lost = tenants::object_of(b"never recorded");
        // another engine sweeps: what a was putting is not its to take
        tenants::sweep(&b, &[&other]);
        assert_eq!(tenants::holds(&b, &lost), at == 2, "{at}");
        // a names what it committed: the rest goes
        tenants::sweep(&a, &[&kept]);
        assert!(!tenants::holds(&a, &lost));
        assert!(tenants::holds(&a, &kept) && tenants::holds(&b, &other));
    }
}

/// The store as one engine reaches it, where another engine collects between
/// the last question of the first pull and its `put`.
struct Losing {
    inner: Arc<dyn velarx_graph::StorageDriver>,
    other: Arc<velarx_graph::varlink::Remote>,
    puts: std::sync::atomic::AtomicUsize,
}

velarx_graph::forward_storage_driver! {
    impl LayerStore for Losing {
        inner: inner;
        forward: [name graph_name capabilities status sync holds_object has_layers repair remake_staged verify_staged commit_staged open_object remove_image image_files image_view leftovers open_file open_additional holds profile check_files enable_verity staged_images measure_layers probe_verity mountable remove_files sweep check collect destroy lock_unused_layers usage];
        fn put(&self, put: BorrowedFd<'_>, layers: &[velarx_graph::NewLayer]) -> velarx_graph::DriverResult<()> {
            if self.puts.fetch_add(1, Ordering::Relaxed) == 0 {
                tenants::sweep(&self.other, &[]);
            }
            self.inner.put(put, layers)
        }
    }
}

velarx_graph::forward_storage_driver! {
    impl ContainerRoots for Losing {
        inner: inner;
        forward: [graph_data image_volume_create roots writable_create writable_paths writable_root writable_size writable_remove writable_exists];
    }
}

/// A file that the store had when the pull asked, and that another engine's
/// collection took before the pull named it, is fetched: the pull ends well
/// and the store has every file of the image.
#[tokio::test(flavor = "multi_thread")]
async fn a_pull_fetches_a_file_that_another_engine_collected_meanwhile() {
    use crate::common::{build_chunked, env, sample, Item, ZSTD};
    let contents: Vec<Vec<u8>> = sample()
        .into_iter()
        .filter_map(|i| match i {
            Item::File { data, .. } if !data.is_empty() => Some(data),
            _ => None,
        })
        .collect();
    let shared = contents.iter().max_by_key(|c| c.len()).unwrap().clone();
    let e = env().await;
    e.publish(&[&build_chunked(&sample())], &[ZSTD]);
    let state = tempfile::tempdir().unwrap();
    let store = Store::in_process(e.service.storage().clone(), state.path(), 8, ());
    let (other, mine) = (store.tenant("a").unwrap(), store.tenant("b").unwrap());
    let lost = tenants::put_object(&other, &shared);
    let losing = Arc::new(Losing {
        inner: mine.clone(),
        other,
        puts: Default::default(),
    });
    let service =
        std::mem::ManuallyDrop::new((*e.service).clone().with_storage_driver(losing.clone()));
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    service
        .pull_with_client(&e.client(), &format!("{}/test:latest", e.host), tx)
        .await
        .unwrap();
    assert_eq!(losing.puts.load(Ordering::Relaxed), 2, "the pull ran again");
    assert!(tenants::holds(&mine, &lost), "the file is not in the store");
    for c in &contents {
        assert!(tenants::holds(&mine, &tenants::object_of(c)));
    }
}

/// The hold the store answers `LockUnusedLayers` with is handed over: the
/// image stays locked while the engine keeps it, and is free when the engine
/// lets it go.
#[test]
fn the_hold_on_unused_layers_is_the_engines_to_let_go() {
    use velarx_fuse::composefs::{layer_image_path, lock_unused_layer_image, LayerUse};
    use velarx_graph::LayerStore as _;
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let db = rt.block_on(Database::open(dir.path().join("db"))).unwrap();
    let pool = velarx_fuse::composefs::pool_dir(dir.path());
    let files = Arc::new(FileStore::new(pool.clone()).unwrap());
    let server = FsServer::new(
        "/nonexistent/velarx-monitor".into(),
        dir.path().join("run"),
        Arc::new(velarx_config::Config::default()),
    );
    let driver = Arc::new(ComposefsDriver::new(
        db,
        files,
        dir.path().join("staging"),
        VerityMode::Off,
        ComposefsOptions::new(server),
    ));
    let key = velarx_db::LayerKey::parse(&format!("sha256:{}", "ab".repeat(32))).unwrap();
    let image = layer_image_path(&pool, &key.file_stem());
    std::fs::write(&image, b"an image").unwrap();
    let state = dir.path().join("serve");
    let store = Store::in_process(driver, &state, 1, (dir, rt));
    let tenant = store.tenant("a").unwrap();
    let found = tenant.lock_unused_layers(&[key]).unwrap();
    assert_eq!(found.hold.len(), 1);
    assert!(matches!(
        lock_unused_layer_image(&image).unwrap(),
        LayerUse::InUse
    ));
    drop(found);
    assert!(matches!(
        lock_unused_layer_image(&image).unwrap(),
        LayerUse::Unused(Some(_))
    ));
}
