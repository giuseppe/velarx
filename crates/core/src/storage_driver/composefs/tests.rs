// SPDX-License-Identifier: Apache-2.0
//! The tests of the driver as a whole, through the traits.

pub(super) mod util;

use super::*;
use crate::storage_driver::composefs::tests::util::{
    driver, driver_for_tests, entry, options_for_tests,
};
use crate::storage_driver::StorageDriver;
use crate::storage_driver::{
    objects, ContainerRoots, DriverErrorKind, IdmapWay, LayerStore, Prefs, Synced,
    VerityEnforcement, Writable, WritableOptions,
};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use velarx_db::{LayerKey, LayerRecord};
use velarx_fuse::composefs::{self as cfs};
use velarx_storage::TocEntryType;
use velarx_storage::VerityMode;
use velarx_types::digest::{Algorithm, Digest};

/// An attribute of the `./` of the layer the host refuses (the value of
/// `security.ima` is no header: `EINVAL` as root, `EPERM` rootless) does
/// not stop the container: the mode and the owner are still set.
#[test]
fn a_root_attribute_the_host_refuses_is_skipped() {
    let mut root = entry("./", TocEntryType::Dir);
    root.mode = 0o750;
    (root.uid, root.gid) = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    root.xattrs.insert("security.ima".into(), "dg==".into());
    let image = velarx_fuse::layer_erofs::layer_image(&[root])
        .unwrap()
        .image;
    let layer = velarx_fuse::erofs_tree::Layer::open(Box::new(image)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    container::set_root(dir.path(), &layer, None).unwrap();
    assert_eq!(dir.path().metadata().unwrap().mode() & 0o7777, 0o750);
}

/// A root whose time is past what a date can say (a damaged image) does
/// not end the engine.
#[test]
fn a_root_time_past_every_date_is_set_without_a_panic() {
    let mut root = entry("./", TocEntryType::Dir);
    (root.uid, root.gid) = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    let mut image = velarx_fuse::layer_erofs::layer_image(&[root])
        .unwrap()
        .image;
    // (the seconds of the root inode, which follows the superblock)
    image[1152 + 32..][..8].copy_from_slice(&i64::MAX.to_le_bytes());
    let layer = velarx_fuse::erofs_tree::Layer::open(Box::new(image)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    container::set_root(dir.path(), &layer, None).unwrap();
}

/// The content of a file that is no object is its extent of the image of
/// the layer that holds it: read back as an object by `open_object`, and
/// not fetched again by a pull (`Session::have`, `holds`).
/// The driver of this process keeps no count of syncs: the engine
/// records nothing of a store with its rows.
#[tokio::test]
async fn a_sync_of_this_process_says_no_store_and_no_generation() {
    let dir = tempfile::tempdir().unwrap();
    let driver = driver_for_tests(dir.path()).await;
    assert_eq!(driver.sync().unwrap(), Synced::default());
}

#[tokio::test]
async fn a_file_an_image_holds_is_read_as_an_object_and_not_fetched() {
    use velarx_content::pull::session::Session;
    let tmp = tempfile::tempdir().unwrap();
    let d = driver(tmp.path()).await;
    std::fs::create_dir_all(&d.staging_dir).unwrap();
    let sha = |b: &[u8]| Digest::of(Algorithm::Sha256, b);
    let key = |name: &[u8]| {
        let mut h = velarx_storage::VerityHasher::new(Algorithm::Sha256);
        h.update(name);
        h.finish()
    };
    let layer = LayerKey::Whole(sha(b"layer"));
    let image = cfs::layer_image_path(d.store.root(), &layer.file_stem());
    std::fs::create_dir_all(image.parent().unwrap()).unwrap();
    let mut bytes = vec![b'.'; 100];
    bytes[40..43].copy_from_slice(b"abc");
    std::fs::write(&image, &bytes).unwrap();
    let held = |digest: String, offset, size| velarx_db::InlinedFile {
        digest,
        offset,
        size,
    };
    d.db.commit_layers(
        vec![velarx_db::LayerCommit {
            record: LayerRecord {
                stream_size: Some(0),
                inline: 4096,
                key: layer,
                blob: None,
                diff_id: Some(sha(b"diff")),
                other_diff_id: None,
                size: 1,
                status: velarx_db::LayerStatus::Ready,
                created_at: "2026-01-01T00:00:00Z".into(),
                registry_ref: None,
                erofs: Some("sha256:a".into()),
                owners: Some("[]".into()),
            },
            files: vec![],
            refs: vec![],
            chunks: vec![],
            toc_digest: sha(b"toc"),
            tarsplit: None,
            blob_checked: false,
            sealed: false,
            inlined: vec![
                held(key(b"abc"), 40, 3),
                held(key(b"far"), 99, 3),
                held(key(b"xyz"), 0, 3),
            ],
        }],
        vec![],
    )
    .await
    .unwrap();
    let mut got = String::new();
    std::io::Read::read_to_string(&mut d.open_object(&key(b"abc"), 3).unwrap(), &mut got).unwrap();
    assert_eq!(got, "abc");
    // (its size is the one the index says, and the extent is in the image)
    for (what, key, size) in [("size", key(b"abc"), 4), ("end", key(b"far"), 3)] {
        let e = d.open_object(&key, size).unwrap_err();
        assert!(
            matches!(e.kind, DriverErrorKind::Corrupt { .. }),
            "{what}: {e}"
        );
    }
    let e = d.open_object(&key(b"none"), 3).unwrap_err();
    assert!(matches!(e.kind, DriverErrorKind::Missing { .. }), "{e}");
    // an object of the store is read as one
    let object = d.store.put(Algorithm::Sha256, b"obj").unwrap();
    assert_eq!(
        d.open_object(&object, 3).unwrap().metadata().unwrap().len(),
        3
    );
    // a pull does not fetch what the image holds: it takes a copy
    let held = velarx_graph::StoreHeld::new(
        Arc::new(d) as Arc<dyn LayerStore>,
        velarx_base::sync::SyncMode::None,
        true,
    );
    let session = Session::create(&tmp.path().join("pulls"), held).unwrap();
    assert!(session.holds(&key(b"abc"), 3).unwrap());
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut session.open_content(&key(b"abc")).unwrap(), &mut got).unwrap();
    assert_eq!(got, b"abc");
    // (a file whose extent holds other bytes than its name says is
    // fetched)
    assert!(!session.holds(&key(b"xyz"), 3).unwrap());
    assert!(!session.holds(&key(b"none"), 4).unwrap());
}

/// What the driver says it can do, through the trait: the engine
/// negotiates with it, so the table is what the code does.
#[tokio::test]
async fn the_driver_says_what_it_can_do() {
    let tmp = tempfile::tempdir().unwrap();
    let d: Arc<dyn StorageDriver> = Arc::new(driver(tmp.path()).await);
    assert_eq!(d.name(), "composefs");
    let c = d.capabilities();
    assert!(c.lazy && c.serve_content && c.rootless);
    assert_eq!(
        c.verity,
        Prefs::new(&[VerityEnforcement::Kernel, VerityEnforcement::OnOpen])
    );
    assert_eq!(
        c.root.idmap,
        Prefs::new(&[IdmapWay::DriverMount, IdmapWay::Translate])
    );
    assert_eq!(c.volume, Some(c.root));
    assert_eq!(c.max_layers, Some(cfs::OVERLAY_MAX_STACK));
}

/// The graph driver podman and Docker report, and the data of a
/// container's root file system, are the driver's.
#[tokio::test]
async fn graph_driver_names_and_data_are_the_drivers() {
    let dir = tempfile::tempdir().unwrap();
    let d = driver_for_tests(dir.path()).await;
    assert_eq!((d.name(), d.graph_name()), ("composefs", "overlay"));
    let w = Writable::new("c1", "/var/b/c1");
    assert_eq!(
        d.graph_data(&w).unwrap(),
        [
            ("UpperDir", "/var/b/c1/overlay/upper"),
            ("WorkDir", "/var/b/c1/overlay/work"),
            ("MergedDir", "/var/b/c1/rootfs"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
    );
    // (the name of the configuration is the one the factory makes)
    let made = crate::storage_driver::open(
        crate::storage_driver::DriverParts {
            db: d.db.clone(),
            pool: crate::storage_driver::Pool::at(dir.path()),
            staging_dir: dir.path().join("staging"),
            fsverity: VerityMode::Off,
        },
        &options_for_tests(dir.path()),
    );
    assert_eq!(velarx_config::StoreKind::Composefs.name(), made.name());
}

#[test]
fn names_of_objects() {
    use objects::is_hex;
    assert!(is_hex("ab", 2));
    assert!(!is_hex("AB", 2));
    assert!(!is_hex("abc", 2));
    assert!(is_hex(&"0".repeat(62), 62));
}

/// The writable layer is where bundles have had it since the first
/// release (`overlay/upper`, `overlay/work`, the merged `rootfs`), made
/// as before: both directories, again without harm, and a size limit
/// (no limits yet) is refused rather than ignored.
#[tokio::test]
async fn the_writable_layer_is_the_overlay_of_the_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let d: Arc<dyn StorageDriver> = Arc::new(driver(tmp.path()).await);
    let bundle = tmp.path().join("bundles/abc");
    let w = Writable::new("abc", &bundle);
    assert_eq!((w.id(), w.bundle()), ("abc", bundle.as_path()));
    let p = d.writable_paths(&w).unwrap();
    assert_eq!(p.upper, bundle.join("overlay/upper"));
    assert_eq!(p.work, Some(bundle.join("overlay/work")));
    assert_eq!(p.merged, bundle.join("rootfs"));
    // nothing there yet: no size, nothing to remove
    assert_eq!(d.writable_size(&w).unwrap(), 0);
    d.writable_remove(&w).unwrap();

    d.writable_create(&w, None, &WritableOptions::default(), None)
        .unwrap();
    assert!(p.upper.is_dir() && p.work.as_ref().unwrap().is_dir());
    let (me_u, me_g) = {
        let m = std::fs::metadata(&p.upper).unwrap();
        (m.uid(), m.gid())
    };
    // the owner is set when there is one (this process owns it already)
    d.writable_create(&w, Some((me_u, me_g)), &WritableOptions::default(), None)
        .unwrap();
    let err = d
        .writable_create(
            &w,
            None,
            &WritableOptions {
                size_limit: Some(1 << 20),
            },
            None,
        )
        .unwrap_err();
    assert!(matches!(err.kind, DriverErrorKind::Unsupported));
    // the size is that of the files (nothing is followed)
    std::fs::create_dir_all(p.upper.join("etc")).unwrap();
    std::fs::write(p.upper.join("etc/a"), b"12345").unwrap();
    std::fs::write(p.upper.join("b"), b"123").unwrap();
    std::os::unix::fs::symlink("/etc", p.upper.join("link")).unwrap();
    assert_eq!(d.writable_size(&w).unwrap(), 8);
    // the work of another container is not touched
    let other = Writable::new("def", bundle.with_file_name("def"));
    d.writable_create(&other, None, &WritableOptions::default(), None)
        .unwrap();
    d.writable_remove(&w).unwrap();
    d.writable_remove(&w).unwrap();
    assert!(!p.upper.exists() && !p.work.as_ref().unwrap().exists());
    assert!(d.writable_paths(&other).unwrap().upper.is_dir());
}
