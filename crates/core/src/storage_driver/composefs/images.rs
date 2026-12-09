// SPDX-License-Identifier: Apache-2.0
//! The EROFS images of the layers: made, written, and put in the store.

use crate::storage_driver::composefs::{join_error, storage_error, ComposefsDriver, NAME};
use crate::storage_driver::{
    objects, DriverError, DriverErrorKind, DriverResult, LayerArtifact, LayerRef, NewLayer, Synced,
};
use std::collections::HashMap;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::{Path, PathBuf};
use tracing::debug;
use velarx_db::LayerKey;
use velarx_fuse::composefs::{self as cfs};
use velarx_graph::images::{write_layer_images_in, Durable};
use velarx_storage::{FileStore, Toc, VerityMode};
use velarx_types::ImageError;

/// Make the images of the layers `(key, TOC)`, in memory.
pub(super) fn build_layer_images(
    layers: &[(LayerKey, &velarx_storage::Toc)],
) -> std::io::Result<Vec<NewLayer>> {
    let built: Vec<std::io::Result<(LayerKey, velarx_fuse::layer_erofs::LayerImage)>> =
        std::thread::scope(|s| {
            let handles: Vec<_> = layers
                .iter()
                .map(|(digest, toc)| {
                    s.spawn(move || {
                        let made = velarx_fuse::layer_erofs::layer_image(&toc.entries);
                        made.map(|b| (*digest, b)).map_err(|e| {
                            std::io::Error::other(format!("the EROFS image of layer {digest}: {e}"))
                        })
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(std::io::Error::other("the making panicked")))
                })
                .collect()
        });
    built
        .into_iter()
        .map(|b| {
            let (digest, image) = b?;
            // (in the algorithm of the digests of the layer: its key)
            let id = image
                .identity(digest.digest().alg())
                .map_err(std::io::Error::other)?;
            Ok(NewLayer {
                key: digest,
                image: image.into(),
                artifact: LayerArtifact {
                    image_digest: id.erofs,
                    owners: id.owners,
                },
            })
        })
        .collect()
}

/// Link the files of `put`, a directory laid out like the objects whose files
/// the engine linked there by the descriptor it measured, by name into the
/// objects of `store`: never over an object that is there, unless that one is
/// damaged ([`velarx_content::pull::commit::link_object`]).  A file the
/// kernel measures as its name is linked as a checked object.  A file that
/// cannot be linked (`EXDEV`: `put` is on another mount than the store) is
/// copied ([`copy_object`]).
pub(super) fn link_put(
    dir: BorrowedFd<'_>,
    store: &velarx_storage::FileStore,
) -> std::io::Result<()> {
    use rayon::prelude::*;
    let put = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let put = put.as_path();
    let mut files = Vec::new();
    for shard in std::fs::read_dir(put)? {
        let shard = shard?;
        for file in std::fs::read_dir(shard.path())? {
            files.push(file?.path());
        }
    }
    files.par_iter().try_for_each(|from| {
        let rel = from
            .strip_prefix(put)
            .map_err(std::io::Error::other)?
            .to_path_buf();
        let named = velarx_storage::Object::from_rel(&rel).ok_or_else(|| {
            std::io::Error::other(format!("{} is no name of an object", from.display()))
        })?;
        let target = store.object_path(&named);
        // (measured only for an object that is there: a file that is new is
        // linked, and nothing reads it)
        let measured = || {
            std::fs::File::open(from)
                .ok()
                .and_then(|f| velarx_storage::measure_file(&f).ok())
                .and_then(|m| m.object())
                .is_some_and(|o| o.to_string() == named.verity)
        };
        match velarx_content::pull::commit::link_object_checked(
            &from.to_string_lossy(),
            &target,
            &named,
            measured,
        ) {
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                let (copy, object) = copy_object(from, &named, store)?;
                velarx_content::pull::commit::link_object(
                    &velarx_sys::fd::proc_str(&copy),
                    &target,
                    &object,
                )
            }
            r => r,
        }
    })
}

/// A copy of the file `from`, which the store cannot link, as the object
/// `named`: a file of the store with no name until it is linked by its
/// descriptor (what is returned lives until then), with
/// fs-verity where the store keeps it, and checked when the kernel measures
/// the copy as its name.  A link fails between two mounts even of one file
/// system: the `put` of an engine in a mount namespace of its own (a
/// rootless one) is on another mount than the root of a store service
/// outside it.
fn copy_object(
    from: &Path,
    named: &velarx_storage::Object,
    store: &velarx_storage::FileStore,
) -> std::io::Result<(velarx_sys::unnamed::Unnamed, velarx_storage::Object)> {
    use std::os::unix::fs::PermissionsExt;
    let source = std::fs::File::open(from)?;
    let writer = velarx_content::pull::unnamed::unnamed_to_link(store.root())?;
    velarx_storage::copy_file(&source, &writer, u64::MAX, || Ok(()))?;
    let copy = writer.reopen_read_only()?;
    if let Some(verity) = store.verity().manager() {
        let verity = verity.for_algorithm(named.alg());
        match verity.enable_file(copy.file(), Path::new(&named.rel())) {
            Ok(()) => {}
            Err(e) if store.verity() == VerityMode::Require => {
                return Err(std::io::Error::other(format!(
                    "fs-verity on the copy of {}: {e}",
                    named.verity
                )))
            }
            Err(e) => debug!(
                "Cannot enable fs-verity on the copy of {}: {e}",
                named.verity
            ),
        }
    }
    copy.set_permissions(std::fs::Permissions::from_mode(velarx_storage::OBJECT_MODE))?;
    let measured = velarx_storage::measure_file(copy.file())
        .ok()
        .and_then(|m| m.object())
        .is_some_and(|o| o.to_string() == named.verity);
    let object = velarx_storage::Object::new(&named.verity, measured)
        .ok_or_else(|| std::io::Error::other("an object of no digest"))?;
    Ok((copy, object))
}

/// Write the images in the store, durably, at once (one barrier).  The same
/// layer makes the same image: one that is there is replaced by the same
/// bytes.
pub(super) fn write_layer_images(
    built: &[NewLayer],
    store: &velarx_storage::FileStore,
) -> std::io::Result<HashMap<LayerKey, LayerArtifact>> {
    write_layer_images_in(built, store.root(), Durable::new(store))
}

/// Make and write the images of the layers `(key, TOC)` in the store.
pub(super) fn make_layer_images(
    layers: &[(LayerKey, &velarx_storage::Toc)],
    store: &velarx_storage::FileStore,
) -> std::io::Result<HashMap<LayerKey, LayerArtifact>> {
    write_layer_images(&build_layer_images(layers)?, store)
}

impl ComposefsDriver {
    /// The images of the layers made from their tables of contents.
    pub(super) async fn make_images(
        &self,
        layers: Vec<(LayerKey, Toc)>,
    ) -> DriverResult<HashMap<LayerKey, LayerArtifact>> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let refs: Vec<(LayerKey, &Toc)> = layers.iter().map(|(d, t)| (*d, t)).collect();
            make_layer_images(&refs, &store)
        })
        .await
        .map_err(join_error)?
        .map_err(storage_error)
    }

    pub(super) fn put(&self, put: BorrowedFd<'_>, layers: &[NewLayer]) -> DriverResult<()> {
        // (the leases of all the layers are held while each part is written:
        // room for all of them, before the first part)
        velarx_base::hardening::ensure_open_files(velarx_base::hardening::open_files_needed(
            layers.len(),
        ))
        .map_err(|e| storage_error(std::io::Error::other(e)))?;
        link_put(put, &self.store).map_err(storage_error)?;
        // (between the link of the files and the barrier of `sync`, which
        // makes the images durable: no barrier of their own)
        write_layer_images_in(
            layers,
            self.store.root(),
            Durable::before_barrier(&self.store),
        )
        .map(drop)
        .map_err(storage_error)
    }

    pub(super) fn sync(&self) -> DriverResult<Synced> {
        self.store
            .barrier(self.store.root())
            .map(|()| Synced::default())
            .map_err(storage_error)
    }

    pub(super) async fn repair(
        &self,
        layers: &[LayerRef],
    ) -> DriverResult<HashMap<LayerKey, LayerArtifact>> {
        let tocs = objects::tocs_of(NAME, &self.db, layers).await?;
        self.make_images(tocs).await
    }

    pub(super) async fn remake_staged(&self, id: &str) -> DriverResult<()> {
        let area = self.staging();
        let refused = |e: ImageError| DriverError::refused(NAME, e);
        let pull = area
            .pull(id)
            .map_err(|e| refused(e.into()))?
            .ok_or_else(|| {
                DriverError::of(NAME, DriverErrorKind::NotFound, format!("the pull {id}"))
            })?;
        let mut tocs = Vec::new();
        let mut recorded = HashMap::new();
        // (the files an image holds are staged with the layer, until it is
        // committed)
        let mut staged = Vec::new();
        for key in &pull.layers {
            let key = LayerKey::parse(key).ok_or_else(|| {
                DriverError::of(
                    NAME,
                    DriverErrorKind::Storage,
                    format!("{key:?} is no layer key"),
                )
            })?;
            if let Some(layer) = area.layer(&key).map_err(|e| refused(e.into()))? {
                tocs.push((
                    key,
                    layer.toc().map_err(|e| refused(e.into()))?,
                    layer.meta.inline,
                ));
                if layer.meta.inline != 0 {
                    staged.push(
                        FileStore::new(area.layer_files(&key))
                            .map_err(|e| DriverError::storage(NAME, e.to_string()))?,
                    );
                }
                recorded.insert(key, layer.meta.erofs.clone());
            }
        }
        let (store, dir) = (self.store.clone(), self.staging_dir.clone());
        tokio::task::spawn_blocking(move || {
            let refs: Vec<(&LayerKey, &Toc, i64)> =
                tocs.iter().map(|(k, t, n)| (k, t, *n)).collect();
            let stored = |key: &str| {
                store
                    .get_path(key)
                    .ok_or_else(|| std::io::ErrorKind::NotFound.into())
                    .and_then(std::fs::File::open)
            };
            let open = |d: &velarx_types::digest::Digest| {
                crate::services::image::storage::open_held(d, &staged, &stored)
            };
            let (ids, _) = crate::services::image::storage::identities_of(&refs, &open, &dir)
                .map_err(refused)?;
            let mut images = ids.images;
            let built: Vec<NewLayer> = ids
                .artifacts
                .into_iter()
                .filter_map(|(key, artifact)| {
                    Some(NewLayer {
                        key,
                        image: images.remove(&key)?,
                        artifact,
                    })
                })
                .collect();
            for l in &built {
                if recorded.get(&l.key) != Some(&l.artifact.image_digest) {
                    return Err(DriverError::of(
                        NAME,
                        DriverErrorKind::Contradicted,
                        format!(
                            "the EROFS image of layer {} is not the one the pull recorded",
                            l.key
                        ),
                    ));
                }
            }
            area.create().map_err(storage_error)?;
            let stand_in = FileStore::new(area.objects_stand_in())
                .map_err(|e| DriverError::storage(NAME, e.to_string()))?
                .with_sync(velarx_base::sync::SyncMode::None);
            write_layer_images_in(&built, stand_in.root(), Durable::new(&stand_in))
                .map_err(storage_error)?;
            Ok(())
        })
        .await
        .map_err(join_error)?
    }

    pub(super) fn open_additional(&self, roots: &[PathBuf]) -> DriverResult<()> {
        // (nothing of a root is opened for writing, locked or created: its
        // directory is looked at, and its files are read when a layer or a
        // file of it is asked for)
        for root in roots {
            if !root.join(cfs::DIR).is_dir() {
                return Err(DriverError::storage(
                    NAME,
                    format!(
                        "additional image store {}: it has no {NAME} store (it was made \
                         with another storage driver; to start without it, remove it \
                         from [[store]])",
                        root.display()
                    ),
                ));
            }
        }
        let dirs: Vec<PathBuf> = roots.iter().map(|r| cfs::pool_dir(r)).collect();
        match self.store.set_additional(dirs) {
            Err(dirs) if dirs != self.store.additional() => Err(DriverError::storage(
                NAME,
                "other additional image stores are open already",
            )),
            _ => Ok(()),
        }
    }

    pub(super) fn profile(&self, image_id: &str) -> DriverResult<Option<std::fs::File>> {
        match std::fs::File::open(cfs::profile_path(self.store.root(), image_id)) {
            Ok(file) => Ok(Some(file)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DriverError::io(NAME, e)),
        }
    }

    pub(super) fn remove_image(&self, image_id: &str) -> DriverResult<()> {
        let p = cfs::profile_path(self.store.root(), image_id);
        match std::fs::remove_file(&p) {
            Ok(()) => {
                debug!("Removed {}", p.display());
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(DriverError::io(
                NAME,
                std::io::Error::new(e.kind(), format!("remove {}: {e}", p.display())),
            )),
        }
    }

    pub(super) fn staged_images(&self, layers: &[LayerKey]) -> DriverResult<Vec<bool>> {
        let stand_in = self.staging().objects_stand_in();
        Ok(layers
            .iter()
            .map(|l| cfs::layer_image_path(&stand_in, &l.file_stem()).is_file())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_driver::composefs::check::layer_problems;
    use crate::storage_driver::composefs::tests::util::{entry, file};
    use crate::storage_driver::{Problem, ProblemKind};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::sync::Arc;
    use velarx_db::LayerKey;
    use velarx_fuse::composefs::{self as cfs};
    use velarx_graph::images::Durable;
    use velarx_storage::TocEntryType;
    use velarx_storage::{FileStore, Toc, VerityMode};
    use velarx_types::digest::{Algorithm, Digest};
    use velarx_types::OciDescriptor;

    /// The files of a batch have their names only once it is committed,
    /// after one barrier, in order, read-only.
    #[test]
    fn the_files_of_a_batch_are_named_together_after_one_barrier() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileStore::new(tmp.path().join("files")).unwrap();
        let dir = tmp.path().join("images");
        let a = dir.join("a");
        let mut d = Durable::new(&store);
        d.replace(&a, b"first", None).unwrap();
        d.replace(&a, b"second", None).unwrap();
        assert!(!a.exists());
        assert_eq!(store.barriers(), 0);
        d.commit().unwrap();
        assert_eq!(store.barriers(), 1);
        assert_eq!(std::fs::read(&a).unwrap(), b"second");
        let mode =
            std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&a).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o444);
        // no temporary file is left
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    /// The images of more layers than the soft limit of open files has room
    /// for are written: a layer holds its lease (taken before, under the
    /// soft limit) and the locks of its files until they have their names.
    #[test]
    fn the_images_of_more_layers_than_the_soft_limit_are_written() {
        velarx_base::testing::in_child(|| {
            rustix::process::setrlimit(
                rustix::process::Resource::Nofile,
                rustix::process::Rlimit {
                    current: Some(512),
                    maximum: Some(4096),
                },
            )
            .unwrap();
            // (a descriptor for the lease of each layer)
            let _leases: Vec<_> = (0..400)
                .map(|_| std::fs::File::open("/dev/null").unwrap())
                .collect();
            let tmp = tempfile::tempdir().unwrap();
            let store = FileStore::new(velarx_fuse::composefs::pool_dir(tmp.path())).unwrap();
            let toc = Toc {
                version: 1,
                entries: vec![file("f", 1)],
                tar_split_digest: None,
            };
            let keys: Vec<_> = (0..400u32)
                .map(|i| LayerKey::Toc(format!("sha256:{i:064x}").parse().unwrap()))
                .collect();
            let layers: Vec<_> = keys.iter().map(|k| (*k, &toc)).collect();
            let made = make_layer_images(&layers, &store).unwrap();
            assert_eq!(made.len(), 400);
        });
    }

    /// The image of a layer is recorded with its digest and owners, and
    /// what `system check` looks at: a missing, changed, or different one.
    #[test]
    fn the_images_of_the_layers_are_made_and_checked() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileStore::new(velarx_fuse::composefs::pool_dir(tmp.path())).unwrap();
        let mut owned = file("home/f", 1);
        (owned.uid, owned.gid) = (1000, 100);
        let toc = Toc {
            version: 1,
            entries: vec![entry("home", TocEntryType::Dir), owned],
            tar_split_digest: None,
        };
        let digest = LayerKey::Toc(format!("sha256:{}", "cd".repeat(32)).parse().unwrap());
        let made = make_layer_images(&[(digest, &toc)], &store).unwrap();
        let m = &made[&digest];
        assert_eq!(m.owners, "[[0,1000],[0,100]]");
        let path = cfs::layer_image_path(store.root(), &digest.file_stem());
        assert!(cfs::layer_index_path(store.root(), &digest.file_stem()).is_file());
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            velarx_storage::composefs_digest_of(velarx_types::digest::Algorithm::Sha256, &bytes),
            m.image_digest
        );
        assert!(layer_problems(&path, Some(&m.image_digest), Some(&toc), None, true).is_empty());
        let kinds = |p: Vec<Problem>| p.into_iter().map(|p| p.kind).collect::<Vec<_>>();
        assert_eq!(
            kinds(layer_problems(&path, None, None, None, true)),
            [ProblemKind::ArtifactMissing]
        );
        let other = Toc {
            entries: vec![file("x", 2)],
            ..toc.clone()
        };
        assert_eq!(
            kinds(layer_problems(
                &path,
                Some(&m.image_digest),
                Some(&other),
                None,
                true
            )),
            [ProblemKind::ArtifactDiffers]
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"x").unwrap();
        assert_eq!(
            kinds(layer_problems(
                &path,
                Some(&m.image_digest),
                Some(&toc),
                None,
                true
            )),
            [
                ProblemKind::ArtifactWritable,
                ProblemKind::ArtifactIdMismatch,
                ProblemKind::ArtifactDiffers
            ]
        );
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            kinds(layer_problems(
                &path,
                Some(&m.image_digest),
                Some(&toc),
                None,
                false
            )),
            [ProblemKind::ArtifactMissing]
        );
    }

    /// On a file system with fs-verity (VELARX_VERITY_DIR): the store links
    /// the files of `put/` that a commit sealed, an object of the store that
    /// lost fs-verity (other bytes under its name) is replaced by the sealed
    /// file, and one that has it is kept.
    #[test]
    fn put_restores_an_object_without_fs_verity_and_keeps_a_sealed_one() {
        use std::os::fd::AsFd;
        use velarx_content::pull::session::Session;
        let Some(dir) = std::env::var_os("VELARX_VERITY_DIR") else {
            return eprintln!("VELARX_VERITY_DIR not set: skipped");
        };
        let tmp = tempfile::tempdir_in(dir).unwrap();
        let store = Arc::new(
            FileStore::new(tmp.path().join("files"))
                .unwrap()
                .with_verity(velarx_storage::VerityMode::On),
        );
        let verity = velarx_storage::VerityMode::On.manager().unwrap();
        // (known by the hash of its content: staged whatever the store has)
        let put = || {
            let s = Session::create(&tmp.path().join("staging"), store.clone()).unwrap();
            s.put_as(
                &Digest::of(Algorithm::Sha256, b"hello").to_string(),
                b"hello",
            )
            .unwrap();
            let object = s.commit(Some(&verity)).unwrap()[0].object.clone();
            link_put(std::fs::File::open(s.put_dir()).unwrap().as_fd(), &store).unwrap();
            store.object_path(&object)
        };
        let sealed = |path: &Path| {
            std::fs::read(path).unwrap() == b"hello"
                && velarx_storage::measure_file(&std::fs::File::open(path).unwrap()).is_ok()
        };
        let path = put();
        assert!(sealed(&path));
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"evil!").unwrap();
        assert_eq!(put(), path);
        assert!(sealed(&path));
        let ino = std::fs::metadata(&path).unwrap().ino();
        put();
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), ino);
    }

    /// A `put/` on another mount than the store, as the one of a rootless
    /// engine (in a mount namespace of its own) is for a store service
    /// outside it: its files cannot be linked (`EXDEV`), and are copied
    /// into the store, with fs-verity where the store keeps it
    /// (VELARX_VERITY_DIR).
    #[test]
    fn put_copies_what_it_cannot_link_from_another_mount() {
        velarx_base::testing::in_child(|| {
            use rustix::thread::UnshareFlags;
            use std::os::fd::AsFd;
            let verity_dir = std::env::var_os("VELARX_VERITY_DIR");
            let tmp = match &verity_dir {
                Some(d) => tempfile::tempdir_in(d).unwrap(),
                None => tempfile::tempdir().unwrap(),
            };
            let mode = if verity_dir.is_some() {
                VerityMode::On
            } else {
                VerityMode::Off
            };
            let put_files = FileStore::new(tmp.path().join("put")).unwrap();
            let id = put_files.put(Algorithm::Sha256, b"hello").unwrap();
            let object = velarx_storage::Object::new(&id, false).unwrap();
            let store = FileStore::new(tmp.path().join("files"))
                .unwrap()
                .with_verity(mode);
            let put = std::fs::File::open(tmp.path().join("put")).unwrap();
            // (the mounts of a new mount namespace are copies: `put` was
            // opened on the mount of the namespace before, the store is
            // reached on its copy)
            if velarx_sys::ns::unshare(UnshareFlags::NEWNS).is_err() {
                let (uid, gid) = (
                    rustix::process::getuid().as_raw(),
                    rustix::process::getgid().as_raw(),
                );
                if let Err(e) = velarx_sys::ns::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
                {
                    return eprintln!("no mount namespace ({e}): skipped");
                }
                std::fs::write("/proc/self/setgroups", "deny").unwrap();
                std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")).unwrap();
                std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")).unwrap();
            }
            let target = store.object_path(&object);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            let from = format!("{}/{}", velarx_sys::fd::proc_str(&put), object.rel());
            assert_eq!(
                rustix::fs::linkat(
                    rustix::fs::CWD,
                    from.as_str(),
                    rustix::fs::CWD,
                    &target,
                    rustix::fs::AtFlags::SYMLINK_FOLLOW
                ),
                Err(rustix::io::Errno::XDEV),
                "a link from the other mount"
            );
            link_put(put.as_fd(), &store).unwrap();
            assert_eq!(std::fs::read(&target).unwrap(), b"hello");
            let copy = std::fs::metadata(&target).unwrap();
            assert_eq!(copy.mode() & 0o777, velarx_storage::OBJECT_MODE);
            let file = std::fs::File::open(&target).unwrap();
            let measured = velarx_storage::measure_file(&file)
                .ok()
                .and_then(|m| m.object());
            if verity_dir.is_some() {
                assert_eq!(measured.map(|m| m.to_string()), Some(id.clone()));
            }
            // (put again: the object is there, nothing is copied)
            link_put(put.as_fd(), &store).unwrap();
            assert_eq!(std::fs::metadata(&target).unwrap().ino(), copy.ino());
            // (no temporary file is left in the store)
            let names: Vec<_> = std::fs::read_dir(store.root())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names, [std::ffi::OsString::from(&object.rel()[..2])]);
        });
    }

    /// The digest a manifest states for a layer is the one its record has,
    /// which is the one the monitor compares the image it mounts with
    /// (`measure_layer_image`, the kernel's measure where the file has
    /// fs-verity: under `VELARX_VERITY_DIR` it must have it).
    #[test]
    fn the_digest_stated_is_the_one_the_monitor_measures() {
        let verity_dir = std::env::var_os("VELARX_VERITY_DIR");
        let tmp = match &verity_dir {
            Some(d) => tempfile::tempdir_in(d).unwrap(),
            None => tempfile::tempdir().unwrap(),
        };
        let store = FileStore::new(velarx_fuse::composefs::pool_dir(tmp.path())).unwrap();
        let toc = Toc {
            version: 1,
            entries: vec![entry("etc", TocEntryType::Dir), file("etc/f", 3)],
            tar_split_digest: None,
        };
        let digest = LayerKey::Whole(format!("sha256:{}", "ef".repeat(32)).parse().unwrap());
        let made = make_layer_images(&[(digest, &toc)], &store).unwrap();
        let mut d = OciDescriptor {
            media_type: "x".into(),
            digest: *digest.digest(),
            size: 1,
            annotations: Default::default(),
        };
        assert!(crate::services::image::seal::state_layer(
            &mut d,
            &made[&digest].image_digest
        ));
        let stated: Vec<String> = crate::services::image::seal::layer_digests(&d)
            .unwrap()
            .iter()
            .map(Digest::plain)
            .collect();
        assert_eq!(stated, [made[&digest].image_digest.clone()]);
        let path = cfs::layer_image_path(store.root(), &digest.file_stem());
        let f = std::fs::File::open(&path).unwrap();
        cfs::measure_layer_image(&f, &path, &stated, false).unwrap();
        if verity_dir.is_some() {
            let m = velarx_storage::measure_file(&f).unwrap();
            assert_eq!(format!("sha256:{}", hex::encode(&m.digest)), stated[0]);
            cfs::measure_layer_image(&f, &path, &stated, true).unwrap();
            assert!(cfs::measure_layer_image(
                &f,
                &path,
                &[format!("sha256:{}", "00".repeat(32))],
                false
            )
            .is_err());
        }
    }
}
