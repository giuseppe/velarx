// SPDX-License-Identifier: Apache-2.0
//! The commit of the layers of a lazy pull into the pool: the files their
//! completion staged are verified, then linked by the descriptor that was
//! measured, and the images the pull made while they were staged are
//! renamed beside them.  The routine is the pull's
//! (`velarx_content::pull::commit`); the engine only says what it staged
//! ([`velarx_graph::StagedLayer`]).

use std::io;
use std::path::{Path, PathBuf};
use velarx_content::pull::commit::{
    commit_verified, verify_layers, Linked, StagedImage, Staging, Verified, Want,
};
use velarx_content::pull::staged::Staging as Area;
use velarx_graph::{LayerDone, StagedCommit, StagedLayer, StagedRefusal};
use velarx_storage::{FileStore, VerityMode};
use velarx_types::digest::{Algorithm, Digest};

/// What the completion staged: the staging directory of each layer, the
/// files asked of each, the stand-in `objects` directory the images of the
/// layers wait in, and the images to name (the index of the layer, its name,
/// its algorithm, the digest the pull recorded for it).
pub(super) struct Staged {
    dirs: Vec<PathBuf>,
    wanted: Vec<Vec<String>>,
    objects: PathBuf,
    images: Vec<StagedImageOf>,
}

type StagedImageOf = (usize, String, Algorithm, String);

impl Staged {
    pub(super) fn of(area: &Area, layers: &[StagedLayer]) -> Self {
        Self {
            dirs: layers.iter().map(|l| area.layer_files(&l.key)).collect(),
            wanted: layers.iter().map(|l| l.wanted.clone()).collect(),
            objects: area.objects_stand_in(),
            images: layers
                .iter()
                .enumerate()
                .filter_map(|(at, l)| {
                    let recorded = l.image.clone()?;
                    Some((at, l.key.file_stem(), l.key.digest().alg(), recorded))
                })
                .collect(),
        }
    }

    fn stagings(&self) -> Vec<Staging<'_>> {
        stagings_of(&self.dirs, &self.wanted, &self.images, &self.objects)
    }
}

/// The staging phase: every file is checked and verified, once, and the
/// staged images against what the layers recorded.  No lock is needed, and
/// none is held by the caller: the reads and hashes of a commit are all here.
pub(super) fn verify(
    staged: &Staged,
    store: &FileStore,
    fsverity: VerityMode,
) -> io::Result<Verified> {
    verify_layers(
        &staged.stagings(),
        (store, store),
        fsverity.manager().as_ref(),
    )
}

/// The locked phase: the names, and nothing that reads, hashes or copies.
/// The files of `keep` are written between the links and the barrier of the
/// store, as the images are.
pub(super) fn commit(
    staged: &Staged,
    verified: Verified,
    store: &FileStore,
    keep: &[LayerDone],
) -> io::Result<StagedCommit> {
    let stagings = staged.stagings();
    let mut write = |_: &[Linked]| {
        for done in keep {
            done.write_files(velarx_fuse::composefs::root_of(store.root()))?;
        }
        Ok(!keep.is_empty())
    };
    let linked = commit_verified(&stagings, verified, store, Some(&mut write))?;
    let images = linked.iter().filter_map(|l| l.image.clone()).collect();
    let refused = linked
        .iter()
        .enumerate()
        .flat_map(|(at, l)| {
            let wants = &stagings[at].wants;
            l.refused.iter().map(move |(i, why)| StagedRefusal {
                at,
                key: wants[*i].key.clone(),
                why: why.clone(),
            })
        })
        .collect();
    let mut seen = std::collections::HashSet::new();
    Ok(StagedCommit {
        objects: linked
            .into_iter()
            .flat_map(|l| l.objects)
            .map(|(_, o)| o)
            .filter(|o| seen.insert(o.verity.clone()))
            .collect(),
        images,
        refused,
    })
}

/// The staging directories of a commit.
fn stagings_of<'a>(
    dirs: &'a [PathBuf],
    wanted: &[Vec<String>],
    images: &'a [StagedImageOf],
    objects: &'a Path,
) -> Vec<Staging<'a>> {
    dirs.iter()
        .enumerate()
        .map(|(i, dir)| Staging {
            dir,
            wants: wanted[i]
                .iter()
                .filter_map(|d| Digest::parse_fsverity(d).ok())
                .map(|digest| Want::by_verity(&digest, None))
                .collect(),
            image: images
                .iter()
                .find(|(at, ..)| *at == i)
                .map(|(_, stem, alg, recorded)| StagedImage {
                    objects,
                    stem,
                    alg: *alg,
                    recorded,
                }),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// The files of the staging `files`, every one of them, named in
    /// `store`: the objects the commit gave them.
    fn link_staged(
        files: &Path,
        store: &FileStore,
        fsverity: VerityMode,
    ) -> io::Result<Vec<velarx_storage::Object>> {
        use velarx_storage::Object;
        let mut digests = Vec::new();
        if let Ok(prefixes) = std::fs::read_dir(files) {
            for prefix in prefixes.flatten() {
                let Ok(entries) = std::fs::read_dir(prefix.path()) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let rel = format!(
                        "{}/{}",
                        prefix.file_name().to_string_lossy(),
                        entry.file_name().to_string_lossy()
                    );
                    if let Some(named) = Object::from_rel(Path::new(&rel)) {
                        digests.push(named.verity);
                    }
                }
            }
        }
        let staged = Staged {
            dirs: vec![files.to_path_buf()],
            wanted: vec![digests],
            objects: PathBuf::new(),
            images: Vec::new(),
        };
        let verified = verify(&staged, store, fsverity)?;
        Ok(commit(&staged, verified, store, &[])?.objects)
    }

    /// A directory of a file system with fs-verity (VELARX_VERITY_DIR).
    fn verity_dir() -> Option<tempfile::TempDir> {
        let Some(dir) = std::env::var_os("VELARX_VERITY_DIR") else {
            eprintln!("VELARX_VERITY_DIR not set: skipped");
            return None;
        };
        Some(tempfile::tempdir_in(dir).unwrap())
    }

    fn objects_store(dir: std::path::PathBuf) -> FileStore {
        FileStore::new(dir).unwrap()
    }

    fn with_verity(path: &std::path::Path) {
        velarx_storage::FsVerityManager::with_config(velarx_storage::FsVerityConfig {
            required: true,
            ..Default::default()
        })
        .enable(path)
        .unwrap();
    }

    fn written(path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .write_all(b"evil")
    }

    #[test]
    fn staged_files_are_copied_when_they_have_no_verity() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = FileStore::new(tmp.path().join("staging/files")).unwrap();
        let store = objects_store(tmp.path().join("store/objects"));
        let good = staging
            .put(velarx_types::digest::Algorithm::Sha256, b"a staged file")
            .unwrap();
        let known = staging
            .put(
                velarx_types::digest::Algorithm::Sha256,
                b"a file the store has",
            )
            .unwrap();
        store
            .put(
                velarx_types::digest::Algorithm::Sha256,
                b"a file the store has",
            )
            .unwrap();
        // a file that is not what its name says
        let bad = format!("fsverity-sha256-12:{}", "ab".repeat(32));
        let bad_path = staging.local_path(&bad).unwrap();
        std::fs::create_dir_all(bad_path.parent().unwrap()).unwrap();
        std::fs::write(&bad_path, b"not that").unwrap();

        link_staged(&tmp.path().join("staging/files"), &store, VerityMode::Off).unwrap();
        let copy = store
            .get_path(&good)
            .expect("the staged file is in the store");
        assert_eq!(std::fs::read(&copy).unwrap(), b"a staged file");
        // a copy of its own (its pool name goes with the link: the file is
        // the store's)
        assert!(staging.get_path(&good).is_none());
        assert!(store.get_path(&bad).is_none(), "an unchecked file went in");
        // the store's own file is not replaced
        assert!(staging.get_path(&known).is_none());
        assert_eq!(
            std::fs::read(store.get_path(&known).unwrap()).unwrap(),
            b"a file the store has"
        );
        // again: nothing to do
        link_staged(&tmp.path().join("staging/files"), &store, VerityMode::Off).unwrap();
    }

    /// Where fs-verity is required a file without it takes no name in the
    /// store: a file system that cannot have it is an error, and the file
    /// stays in the pool.
    #[test]
    fn a_required_fs_verity_that_cannot_be_enabled_gives_no_name() {
        let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
        let staging = FileStore::new(tmp.path().join("staging/files")).unwrap();
        let store = objects_store(tmp.path().join("store/objects"));
        let digest = staging
            .put(velarx_types::digest::Algorithm::Sha256, b"a staged file")
            .unwrap();
        let err = link_staged(
            &tmp.path().join("staging/files"),
            &store,
            VerityMode::Require,
        )
        .unwrap_err();
        assert!(err.to_string().contains("fs-verity is required"), "{err}");
        assert!(!store.contains_local(&digest));
        assert!(staging.get_path(&digest).is_some());
        // without the requirement the file takes its name
        link_staged(&tmp.path().join("staging/files"), &store, VerityMode::On).unwrap();
        assert!(store.contains_local(&digest));
    }

    #[test]
    fn a_committed_file_cannot_be_written_from_the_staging() {
        let Some(tmp) = verity_dir() else { return };
        let staging = FileStore::new(tmp.path().join("staging/files")).unwrap();
        let store = objects_store(tmp.path().join("store/objects"));
        let digest = staging
            .put(velarx_types::digest::Algorithm::Sha256, b"a staged file")
            .unwrap();
        let staged = staging.get_path(&digest).unwrap();
        with_verity(&staged);
        let reader = std::fs::File::open(&staged).unwrap();
        let ino = std::fs::metadata(&staged).unwrap().ino();

        let objects =
            link_staged(&tmp.path().join("staging/files"), &store, VerityMode::On).unwrap();
        let committed = store.get_path(&digest).unwrap();
        assert_eq!(std::fs::metadata(&committed).unwrap().ino(), ino);
        assert!(staging.get_path(&digest).is_none(), "the staging keeps it");
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[0].verity, digest);
        // the kernel measures the digest it is named by
        assert!(objects[0].checked);
        assert_eq!(committed, store.object_path(&objects[0]));
        // the new name, and the descriptor from before (by /proc)
        let by_fd = velarx_sys::fd::proc_path(&reader);
        for path in [&by_fd, &committed] {
            let e = written(path).unwrap_err();
            assert!(
                matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM | libc::EACCES | libc::ETXTBSY)
                ),
                "{path:?}: {e}"
            );
        }
        let mut ro = &reader;
        let mut content = Vec::new();
        std::io::Read::read_to_end(&mut ro, &mut content).unwrap();
        assert_eq!(content, b"a staged file");
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&committed)
            .is_err());
    }

    /// A staged file without fs-verity is copied, and the copy gets it:
    /// its object is the one the kernel measures, read-only.
    #[test]
    fn a_copy_gets_fs_verity() {
        let Some(tmp) = verity_dir() else { return };
        let staging = FileStore::new(tmp.path().join("staging/files")).unwrap();
        let store = objects_store(tmp.path().join("store/objects"));
        let digest = staging
            .put(
                velarx_types::digest::Algorithm::Sha256,
                b"a staged file without fs-verity",
            )
            .unwrap();
        let objects =
            link_staged(&tmp.path().join("staging/files"), &store, VerityMode::On).unwrap();
        assert_eq!(objects.len(), 1);
        assert!(objects[0].checked, "the copy has no fs-verity");
        let committed = store.get_path(&digest).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&committed).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, velarx_storage::OBJECT_MODE);
    }

    /// A file with another name than the staging's is not what a fetcher
    /// was asked to stage: it is refused, and the store takes none of it.
    #[test]
    fn a_staged_file_with_another_name_is_refused() {
        let Some(tmp) = verity_dir() else { return };
        let staging = FileStore::new(tmp.path().join("staging/files")).unwrap();
        let store = objects_store(tmp.path().join("store/objects"));
        let digest = staging
            .put(
                velarx_types::digest::Algorithm::Sha256,
                b"a staged file with two names",
            )
            .unwrap();
        let staged = staging.get_path(&digest).unwrap();
        with_verity(&staged);
        let other = tmp.path().join("workers-name");
        std::fs::hard_link(&staged, &other).unwrap();
        let objects =
            link_staged(&tmp.path().join("staging/files"), &store, VerityMode::On).unwrap();
        assert!(objects.is_empty());
        assert!(store.get_path(&digest).is_none());
        assert_eq!(
            std::fs::read(&other).unwrap(),
            b"a staged file with two names"
        );
    }

    #[test]
    fn a_file_the_store_has_is_kept_and_the_staged_one_goes() {
        let Some(tmp) = verity_dir() else { return };
        let staging = FileStore::new(tmp.path().join("staging/files")).unwrap();
        let store = objects_store(tmp.path().join("store/objects"));
        let digest = staging
            .put(velarx_types::digest::Algorithm::Sha256, b"the same content")
            .unwrap();
        with_verity(&staging.get_path(&digest).unwrap());
        store
            .put(velarx_types::digest::Algorithm::Sha256, b"the same content")
            .unwrap();
        let before = std::fs::metadata(store.get_path(&digest).unwrap())
            .unwrap()
            .ino();
        assert_ne!(
            before,
            std::fs::metadata(staging.get_path(&digest).unwrap())
                .unwrap()
                .ino()
        );
        link_staged(&tmp.path().join("staging/files"), &store, VerityMode::On).unwrap();
        assert_eq!(
            std::fs::metadata(store.get_path(&digest).unwrap())
                .unwrap()
                .ino(),
            before
        );
        assert!(staging.get_path(&digest).is_none());
    }

    #[test]
    fn commits_of_the_same_files_in_parallel() {
        for verity in [false, true] {
            let tmp = if verity {
                let Some(tmp) = verity_dir() else { continue };
                tmp
            } else {
                tempfile::tempdir().unwrap()
            };
            let mode = if verity {
                VerityMode::On
            } else {
                VerityMode::Off
            };
            let staging = FileStore::new(tmp.path().join("staging/files")).unwrap();
            let store = objects_store(tmp.path().join("store/objects"));
            let mut contents = Vec::new();
            for i in 0..40 {
                let data = format!("file number {i}").repeat(i * 50 + 1);
                let digest = staging
                    .put(velarx_types::digest::Algorithm::Sha256, data.as_bytes())
                    .unwrap();
                if verity {
                    with_verity(&staging.get_path(&digest).unwrap());
                }
                contents.push((digest, data));
            }
            let files = tmp.path().join("staging/files");
            std::thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        link_staged(&files, &store, mode).unwrap();
                    });
                }
            });
            for (digest, data) in &contents {
                let path = store.get_path(digest).expect("committed");
                assert_eq!(std::fs::read(&path).unwrap(), data.as_bytes());
            }
            let leftovers = std::fs::read_dir(tmp.path().join("store/objects"))
                .unwrap()
                .flatten()
                .flat_map(|d| {
                    if d.path().is_dir() {
                        std::fs::read_dir(d.path()).unwrap().flatten().collect()
                    } else {
                        vec![d]
                    }
                })
                .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
                .count();
            assert_eq!(leftovers, 0, "temporary files are left");
        }
    }

    #[test]
    fn a_link_in_the_staging_is_not_committed() {
        let tmp = tempfile::tempdir().unwrap();
        let store = objects_store(tmp.path().join("store/objects"));
        let data = b"what the link points to";
        let digest =
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, data);
        let outside = tmp.path().join("outside");
        std::fs::write(&outside, data).unwrap();
        let staged = tmp.path().join("staging/files");
        let path = FileStore::new(&staged)
            .unwrap()
            .local_path(&digest)
            .unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        link_staged(&staged, &store, VerityMode::Off).unwrap();
        assert!(!store.contains_local(&digest));
    }
}
