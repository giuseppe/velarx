// SPDX-License-Identifier: Apache-2.0
//! The images of the layers the engine made, written in the objects directory
//! of a store or in the stand-in of the staging area for the layers of a lazy
//! pull.

use crate::feed::MadeImage;
use crate::LayerArtifact;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use velarx_types::digest::Algorithm;
use velarx_types::LayerKey;

/// Files written through temporary files of their directories and made
/// durable together: their contents with one barrier of the file system
/// (`[storage] sync`), then their names in the order they were given, then
/// the directories.  A crash leaves a file whole or not there, never
/// empty; a sync for each file cost more than making the images.
pub struct Durable<'a> {
    store: &'a velarx_storage::FileStore,
    files: Vec<(tempfile::TempPath, velarx_storage::TempLock, PathBuf)>,
    /// Whether the commit makes the files durable itself: not when a
    /// barrier of the caller does (the images of a pull are written between
    /// the link of its files and the barrier of the store; one that
    /// replaces a file is made durable before it takes the place)
    sync: bool,
}

impl<'a> Durable<'a> {
    pub fn new(store: &'a velarx_storage::FileStore) -> Self {
        Self {
            store,
            files: Vec::new(),
            sync: true,
        }
    }

    /// Files whose durability is the caller's: a barrier of the store that
    /// comes after [`Durable::commit`].
    pub fn before_barrier(store: &'a velarx_storage::FileStore) -> Self {
        Self {
            sync: false,
            ..Self::new(store)
        }
    }

    /// `contents` for `path`, in place of what is there, read-only; with
    /// `verity` (the algorithm of the digests of the layer), fs-verity with
    /// its hash is enabled on it where the file system has it, and a failure
    /// to enable it there is an error.
    pub fn replace(
        &mut self,
        path: &Path,
        contents: &[u8],
        verity: Option<Algorithm>,
    ) -> std::io::Result<()> {
        use std::io::Write;
        self.replace_with(path, verity, |mut to| to.write_all(contents))
    }

    /// [`Durable::replace`] with what `write` writes to the file.
    pub fn replace_with(
        &mut self,
        path: &Path,
        verity: Option<Algorithm>,
        write: impl FnOnce(&std::fs::File) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = path
            .parent()
            .ok_or_else(|| std::io::Error::other("an image path without a directory"))?;
        std::fs::create_dir_all(dir)?;
        // (locked until it has its name, which is how the check tells it
        // from a leftover)
        let (tmp, lock) = velarx_storage::create_locked(dir, ".tmp", 0o600)?;
        write(tmp.as_file())?;
        // (closed for writing, and writable by its owner: what enabling
        // fs-verity needs)
        let tmp = tmp.into_temp_path();
        // (where the file system has fs-verity, never an image without it:
        // the overlay is mounted with the verity of the store, and the image
        // would be measured against nothing)
        if let Some((m, alg)) = velarx_storage::VerityMode::On.manager().zip(verity) {
            m.for_algorithm(alg)
                .enable(&tmp)
                .map_err(|e| std::io::Error::other(format!("{}: {e}", path.display())))?;
        }
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o444))?;
        self.files.push((tmp, lock, path.to_path_buf()));
        Ok(())
    }

    /// Make the files durable and give them their names.
    pub fn commit(self) -> std::io::Result<()> {
        let Some(dir) = self
            .files
            .first()
            .and_then(|(_, _, p)| p.parent())
            .map(Path::to_path_buf)
        else {
            return Ok(());
        };
        if self.sync {
            self.store.barrier(&dir)?;
        }
        let mut dirs = std::collections::BTreeSet::new();
        for (tmp, _lock, path) in self.files {
            // (an image of a layer that is recorded already is never replaced
            // by bytes that are not on the disk: a crash after the rename
            // and before the barrier would tear what its row names.  A new
            // name has no row yet and its barrier is the caller's: a torn
            // image nothing records is made again by the pull that finds no
            // row, and checked against the digest before it is adopted)
            if !self.sync && path.exists() {
                std::fs::File::open(&tmp)?.sync_data()?;
            }
            tmp.persist(&path).map_err(|e| e.error)?;
            if let Some(d) = path.parent() {
                dirs.insert(d.to_path_buf());
            }
        }
        if !self.sync {
            return Ok(());
        }
        dirs.iter().try_for_each(|d| self.store.sync_dir(d))
    }
}

/// An image of a layer the engine made, for the store to write, with what
/// is recorded of it.
pub struct NewLayer {
    pub key: LayerKey,
    pub image: MadeImage,
    pub artifact: LayerArtifact,
}

/// Write the images, durably, at once (one barrier of `durable`).  The same
/// layer makes the same image: one that is there is replaced by the same
/// bytes.  `objects` stands for the objects directory of the store whose
/// `composefs/` they go to (the staging area's, for the layers of a lazy
/// pull).
pub fn write_layer_images_in(
    layers: &[NewLayer],
    objects: &Path,
    mut durable: Durable<'_>,
) -> std::io::Result<HashMap<LayerKey, LayerArtifact>> {
    // (each of the two files of a layer holds its lock until it has its name,
    // all at once; a pull has made room for its leases beside them,
    // `open_files_to_pull`)
    velarx_base::hardening::ensure_open_files(velarx_base::hardening::open_files_needed(
        layers.len(),
    ))
    .map_err(std::io::Error::other)?;
    let mut out = HashMap::new();
    for NewLayer {
        key: digest,
        image,
        artifact: made,
    } in layers
    {
        let digest = *digest;
        durable.replace(
            &velarx_fuse::composefs::layer_index_path(objects, &digest.file_stem()),
            &image.index,
            None,
        )?;
        durable.replace_with(
            &velarx_fuse::composefs::layer_image_path(objects, &digest.file_stem()),
            Some(digest.digest().alg()),
            |to| image.image.write_to(to),
        )?;
        out.insert(digest, made.clone());
    }
    durable.commit()?;
    Ok(out)
}
