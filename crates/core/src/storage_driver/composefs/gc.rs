// SPDX-License-Identifier: Apache-2.0
//! What the driver collects, counts and removes.

use crate::storage_driver::composefs::probe::PROBE_PREFIX;
use crate::storage_driver::composefs::{ComposefsDriver, NAME};
use crate::storage_driver::{
    objects, Collected, DriverError, DriverResult, Keep, Leftover, Leftovers, UnusedLayers, Usage,
};
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;
use tracing::debug;
use velarx_db::LayerKey;
use velarx_fuse::composefs::{self as cfs};
use velarx_graph::objects::sweep;

/// The temporary files of the composefs directory that are leftovers: those
/// of a writer that is gone (`.tmp*`, by their lock) and the others that are
/// old enough (the image of the probe, which is locked once it is opened
/// only).
fn stray_images(composefs: &Path, grace: Duration) -> std::io::Result<Vec<Leftover>> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir(composefs) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let gone = if name.starts_with(".tmp") && !name.starts_with(PROBE_PREFIX) {
                velarx_storage::is_abandoned(&entry.path())?
            } else {
                (name.starts_with(".tmp") || name.starts_with(".image"))
                    && objects::idle(&entry.path()).is_some_and(|d| d >= grace)
            };
            if gone {
                found.push(Leftover::new(
                    entry.path(),
                    "a temporary file of the composefs images",
                ));
            }
        }
    }
    Ok(found)
}

impl ComposefsDriver {
    pub(super) async fn leftovers(
        &self,
        recorded: &HashSet<String>,
        grace: Duration,
        repair: bool,
    ) -> DriverResult<Leftovers> {
        let objects = self.store.root().to_path_buf();
        let recorded = recorded.clone();
        tokio::task::spawn_blocking(move || {
            let mut found = objects::objects(&objects, &recorded, grace)?;
            found
                .stray
                .extend(stray_images(&cfs::images_dir(&objects), grace)?);
            found.stray.sort_by(|a, b| a.path.cmp(&b.path));
            if repair {
                objects::mend(&mut found);
            }
            Ok(found)
        })
        .await
        .map_err(|e| DriverError::storage(NAME, e.to_string()))?
        .map_err(|e| DriverError::io(NAME, e))
    }

    /// The layers whose image is locked: mounted by the kernel, which holds
    /// the lock, or served by an image server.
    pub(super) fn lock_unused_layers(&self, layers: &[LayerKey]) -> DriverResult<UnusedLayers> {
        let objects = self.store.root();
        let mut out = UnusedLayers::default();
        for key in layers {
            let image = cfs::layer_image_path(objects, &key.file_stem());
            match cfs::lock_unused_layer_image(&image).map_err(|e| DriverError::io(NAME, e))? {
                cfs::LayerUse::InUse => {
                    debug!("composefs: the layer {key} is in use: its image is locked");
                    out.in_use.insert(*key);
                }
                cfs::LayerUse::Unused(Some(file)) => out.hold.push(file.into()),
                cfs::LayerUse::Unused(None) => {}
            }
        }
        Ok(out)
    }

    pub(super) fn collect(&self, keep: &Keep) -> DriverResult<Collected> {
        let objects = self.store.root();
        let dir = cfs::images_dir(objects);
        let mut known: std::collections::HashSet<std::ffi::OsString> = Default::default();
        // (the pool is a directory of this one)
        known.extend(objects.file_name().map(|n| n.to_os_string()));
        for key in &keep.layers {
            for p in [
                cfs::layer_image_path(objects, &key.file_stem()),
                cfs::layer_index_path(objects, &key.file_stem()),
            ] {
                known.extend(p.file_name().map(|n| n.to_os_string()));
            }
        }
        // (what this driver holds per image is a startup profile; a pull in
        // progress has one too.  Its other state is the writable layers of the
        // containers, which are in their bundles and never collected here)
        for id in keep.images.iter().chain(&keep.pulls) {
            let p = cfs::profile_path(objects, id);
            known.extend(p.file_name().map(|n| n.to_os_string()));
        }
        Ok(sweep(
            &dir,
            |name| known.contains(name),
            "composefs image",
            // a writer in progress has a temporary file (it holds its lock)
            |path, out| match velarx_storage::remove_abandoned(path) {
                Ok(Some(size)) => {
                    debug!("Removed the temporary file {}", path.display());
                    out.bytes_freed += size;
                }
                Ok(None) => {}
                Err(err) => out
                    .errors
                    .push(format!("Failed to remove {}: {err}", path.display())),
            },
        ))
    }

    pub(super) fn destroy(&self) -> DriverResult<()> {
        // (the objects and the images of the layers: the directory of the
        // driver in the store, never the store itself, nor a mount below it)
        let dir = cfs::root_of(self.store.root()).join(cfs::DIR);
        // (a reset that stopped half way is run again)
        match velarx_base::tree::remove_dir_all_confined(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(DriverError::storage(
                NAME,
                format!("remove {}: {e}", dir.display()),
            )),
        }
    }

    pub(super) fn usage(&self) -> DriverResult<Usage> {
        let objects = self.store.root();
        let files = objects::files_usage(objects);
        // (the pool is in the directory of the images)
        let all = objects::files_usage(&cfs::images_dir(objects));
        Ok(Usage {
            files,
            // (counted apart, while a pull may add files)
            artifacts: (all.0.saturating_sub(files.0), all.1.saturating_sub(files.1)),
        })
    }
}

#[cfg(test)]
mod tests {

    use crate::storage_driver::composefs::probe::PROBE_PREFIX;
    use crate::storage_driver::composefs::tests::util::{driver, driver_for_tests, entry, file};
    use crate::storage_driver::Keep;
    use std::collections::HashSet;
    use std::time::Duration;
    use velarx_db::LayerKey;
    use velarx_fuse::composefs::{self as cfs};
    use velarx_storage::Toc;
    use velarx_storage::TocEntryType;

    /// What the collection of the driver keeps is what it is told, and the
    /// usage counts the files.
    #[tokio::test]
    async fn a_collection_keeps_what_it_is_told() {
        let tmp = tempfile::tempdir().unwrap();
        let d = driver(tmp.path()).await;
        let toc = Toc {
            version: 1,
            entries: vec![entry("etc", TocEntryType::Dir), file("etc/f", 1)],
            tar_split_digest: None,
        };
        let key = LayerKey::Whole(format!("sha256:{}", "cd".repeat(32)).parse().unwrap());
        d.make_images(vec![(key, toc)]).await.unwrap();
        let path = cfs::layer_image_path(d.store.root(), &key.file_stem());
        assert_eq!(d.usage().unwrap().artifacts.0, 2);
        let kept = d
            .collect(&Keep {
                layers: vec![key],
                images: vec![],
                ..Keep::default()
            })
            .unwrap();
        assert_eq!((kept.bytes_freed, kept.errors.len()), (0, 0));
        assert!(path.is_file());
        // a profile of an image that is kept is kept, and a leftover is not
        let profile = cfs::profile_path(d.store.root(), "img");
        std::fs::write(&profile, b"[]").unwrap();
        let stale = cfs::profile_path(d.store.root(), "gone");
        std::fs::write(&stale, b"[]").unwrap();
        let kept = d
            .collect(&Keep {
                layers: vec![key],
                images: vec!["img".into()],
                ..Keep::default()
            })
            .unwrap();
        assert_eq!(kept.bytes_freed, 2);
        assert!(profile.is_file() && !stale.exists());
        d.remove_image("img").unwrap();
        assert!(!profile.exists());
        let gone = d.collect(&Keep::default()).unwrap();
        assert!(gone.bytes_freed > 0 && gone.errors.is_empty());
        assert!(!path.exists());
        assert_eq!(d.usage().unwrap().artifacts, (0, 0));
    }

    /// `destroy` removes the objects and the images of the driver, its whole
    /// directory, and nothing of the engine's nor of an additional store; a
    /// second call is no error.
    #[tokio::test]
    async fn destroy_removes_the_directory_of_the_driver_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let d = driver_for_tests(dir.path()).await;
        let other = tempfile::tempdir().unwrap();
        let theirs = cfs::pool_dir(other.path()).join("ab");
        std::fs::create_dir_all(&theirs).unwrap();
        std::fs::write(theirs.join("x"), "x").unwrap();
        d.open_additional(&[other.path().to_path_buf()]).unwrap();
        let objects = cfs::pool_dir(dir.path());
        std::fs::create_dir_all(objects.join("ab")).unwrap();
        std::fs::write(objects.join("ab").join("x"), "x").unwrap();
        std::fs::write(cfs::images_dir(&objects).join("layer.erofs"), "x").unwrap();
        std::fs::write(dir.path().join("store.toml"), "x").unwrap();
        d.destroy().unwrap();
        assert!(!dir.path().join(cfs::DIR).exists());
        assert!(dir.path().join("store.toml").exists());
        assert!(theirs.join("x").exists());
        d.destroy().unwrap();
    }

    #[tokio::test]
    async fn leftovers_are_old_temporary_files_and_objects_no_row_names() {
        let dir = tempfile::tempdir().unwrap();
        let d = driver_for_tests(dir.path()).await;
        let objects = cfs::pool_dir(dir.path());
        let name = |c: char| c.to_string().repeat(62);
        for (sub, file) in [
            ("ab", name('a')),
            ("ab", name('b')),
            ("ab", ".tmp-x".into()),
        ] {
            std::fs::create_dir_all(objects.join(sub)).unwrap();
            std::fs::write(objects.join(sub).join(file), "x").unwrap();
        }
        let images = cfs::images_dir(&objects);
        std::fs::write(images.join(".tmp1"), "x").unwrap();
        // (the image of a probe of file-backed EROFS a crash left)
        std::fs::write(images.join(format!("{PROBE_PREFIX}x.erofs")), "x").unwrap();
        std::fs::write(images.join("layer-a.v3.erofs"), "x").unwrap();
        let recorded: HashSet<String> = [format!("fsverity-sha256-12:ab{}", name('a'))].into();
        let found = d
            .leftovers(&recorded, Duration::from_secs(0), false)
            .await
            .unwrap();
        let orphans: Vec<_> = found.orphans.iter().map(|l| &l.path).collect();
        assert_eq!(orphans, [&objects.join("ab").join(name('b'))]);
        assert!(found.gone.is_empty(), "{found:?}");
        let strays: Vec<_> = found
            .stray
            .iter()
            .map(|l| {
                (
                    l.path.file_name().unwrap().to_str().unwrap().to_string(),
                    l.why.as_str(),
                )
            })
            .collect();
        assert_eq!(
            strays,
            [
                (
                    format!("{PROBE_PREFIX}x.erofs"),
                    "a temporary file of the composefs images"
                ),
                (
                    ".tmp1".to_string(),
                    "a temporary file of the composefs images"
                ),
                (".tmp-x".to_string(), "a temporary file in the objects"),
            ]
        );
        // (a file that is not a temporary file and changed within the grace
        // period may be being written; a temporary file is a leftover when
        // nobody holds its lock, however young)
        let young = d
            .leftovers(&recorded, Duration::from_secs(3600), false)
            .await
            .unwrap();
        assert!(young.orphans.is_empty());
        assert_eq!(young.stray.len(), 2, "{young:?}");
        // (a repair removes them, and says so)
        let mended = d
            .leftovers(&recorded, Duration::from_secs(0), true)
            .await
            .unwrap();
        assert!(mended
            .orphans
            .iter()
            .all(|l| l.repaired && !l.path.exists()));
        assert!(mended.stray.iter().all(|l| l.repaired && !l.path.exists()));
        assert!(images.join("layer-a.v3.erofs").exists());
    }
}
