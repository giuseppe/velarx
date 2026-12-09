// SPDX-License-Identifier: Apache-2.0
//! What the tests of the `composefs` driver and of its parts share.

use crate::storage_driver::composefs::plan::LayerFiles;
use crate::storage_driver::composefs::{ComposefsDriver, ComposefsOptions, ImageServer};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use velarx_db::{Database, LayerKey, LayerRecord};
use velarx_fuse::composefs::{self as cfs};
use velarx_storage::{FileStore, Toc, VerityMode};
use velarx_storage::{TocEntry, TocEntryType};
use velarx_types::digest::{Algorithm, Digest};

pub(crate) fn entry(name: &str, t: TocEntryType) -> TocEntry {
    let mut e = velarx_fuse::dir_entry(name);
    e.entry_type = t;
    e
}

pub(crate) fn file(name: &str, byte: u8) -> TocEntry {
    let mut e = entry(name, TocEntryType::Reg);
    (e.size, e.fsverity) = (
        3,
        velarx_storage::to_toc(&format!(
            "fsverity-sha256-12:{}",
            format!("{byte:02x}").repeat(32)
        )),
    );
    e
}

/// A layer image that holds the files `a` (50 bytes) and `b` (a few
/// blocks) itself: its path (read-only), the table of contents, the
/// extents and the digest recorded.
pub(crate) fn held_layer(dir: &Path) -> (PathBuf, Toc, Vec<velarx_db::InlinedFile>, String) {
    use std::os::unix::fs::PermissionsExt;
    let contents: HashMap<Digest, Vec<u8>> = [("a", 50), ("b", 10_000)]
        .into_iter()
        .map(|(name, size)| {
            let data = vec![name.as_bytes()[0]; size];
            let digest = velarx_storage::fsverity_digest_of(Algorithm::Sha256, &data);
            (Digest::parse_fsverity(&digest).unwrap(), data)
        })
        .collect();
    let entries: Vec<TocEntry> = ["a", "b"]
        .into_iter()
        .map(|name| {
            let (digest, data) = contents
                .iter()
                .find(|(_, d)| d[0] == name.as_bytes()[0])
                .unwrap();
            let mut e = entry(name, TocEntryType::Reg);
            (e.size, e.fsverity) = (data.len() as u64, Some(*digest));
            e
        })
        .collect();
    let open = |d: &Digest| {
        let path = dir.join(d.hex());
        std::fs::write(&path, &contents[d])?;
        std::fs::File::open(path)
    };
    let inline = velarx_fuse::layer_erofs::Inline {
        threshold: -1,
        open: &open,
    };
    let path = dir.join("layer.erofs");
    let mut image = Vec::new();
    let written =
        velarx_fuse::layer_erofs::write_layer_image(&entries, &inline, &mut image).unwrap();
    std::fs::write(&path, &image).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let extents = written
        .extents
        .iter()
        .map(|e| velarx_db::InlinedFile {
            digest: e.digest.to_string(),
            offset: e.offset,
            size: e.size,
        })
        .collect();
    let toc = Toc {
        version: 1,
        entries,
        tar_split_digest: None,
    };
    let recorded = velarx_storage::composefs_digest_of(Algorithm::Sha256, &image);
    (path, toc, extents, recorded)
}

pub(crate) async fn driver(dir: &Path) -> ComposefsDriver {
    driver_for_tests(dir).await
}

/// The layer `bytes` as its image: the record, and where the driver finds
/// the image (in the store of `d`).
pub(crate) fn a_layer(d: &ComposefsDriver, bytes: &str) -> (LayerKey, LayerRecord, LayerFiles) {
    let key = LayerKey::Whole(format!("sha256:{}", "aa".repeat(32)).parse().unwrap());
    let image = cfs::layer_image_path(d.store.root(), &key.file_stem());
    std::fs::create_dir_all(image.parent().unwrap()).unwrap();
    std::fs::write(&image, bytes).unwrap();
    let record = LayerRecord {
        stream_size: Some(0),
        inline: 0,
        key,
        blob: None,
        diff_id: None,
        other_diff_id: None,
        size: 1,
        status: velarx_db::LayerStatus::Ready,
        created_at: String::new(),
        registry_ref: None,
        erofs: Some("sha256:ee".into()),
        owners: None,
    };
    let layer = LayerFiles {
        layer: key.to_string(),
        image,
        index: PathBuf::new(),
    };
    (key, record, layer)
}

/// The options of a driver on a scratch store in `dir`, for the tests of what
/// uses one: the image server is the monitor next to the test (the unit tests
/// of this package do not start it; the integration tests build and use the
/// real one).
pub(crate) fn options_for_tests(dir: &Path) -> ComposefsOptions {
    ComposefsOptions::new(ImageServer::new(
        velarx_base::spawn::binary(),
        dir.join("run"),
        Arc::new(velarx_config::Config::default()),
    ))
}

/// A driver on a scratch store in `dir`, for the tests of what uses one.
pub(crate) async fn driver_for_tests(dir: &Path) -> ComposefsDriver {
    let db = Database::open(dir.join("db")).await.unwrap();
    let store = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir)).unwrap());
    ComposefsDriver::new(
        db,
        store,
        dir.join("staging"),
        VerityMode::Off,
        options_for_tests(dir),
    )
}
