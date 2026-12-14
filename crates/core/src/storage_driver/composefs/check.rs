// SPDX-License-Identifier: Apache-2.0
//! What `system check` looks at in the images of the layers.

use crate::services::image::seal;
use crate::storage_driver::composefs::{join_error, ComposefsDriver, NAME};
use crate::storage_driver::{objects, DriverError, DriverResult, Problem, ProblemKind};
use std::path::{Path, PathBuf};
use velarx_config::ComposefsDigests;
use velarx_db::{ImageRecord, LayerKey, LayerRecord};
use velarx_fuse::composefs::{self as cfs};
use velarx_graph::objects::problem;
use velarx_storage::Toc;
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::OciManifest;

/// What is wrong with the image of a layer at `path`, recorded with the
/// fs-verity digest `recorded`; `full` reads it, and compares it with the
/// image its table of contents makes.  A layer whose image holds files
/// itself (`held`: its threshold and where each file is) has no image its
/// table alone makes: `full` reads it in pieces, never whole in memory, and
/// hashes each file it holds against the digest the table gives.
pub(super) fn layer_problems(
    path: &Path,
    recorded: Option<&str>,
    toc: Option<&velarx_storage::Toc>,
    held: Option<(i64, &[velarx_db::InlinedFile])>,
    full: bool,
) -> Vec<Problem> {
    use std::os::unix::fs::PermissionsExt;
    let mut found = Vec::new();
    let Some(recorded) = recorded else {
        found.push(problem(
            ProblemKind::ArtifactMissing,
            path,
            "the EROFS image of the layer is not recorded",
        ));
        return found;
    };
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => {
            found.push(problem(
                ProblemKind::ArtifactUnreadable,
                path,
                "the EROFS image of the layer is not a regular file",
            ));
            return found;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            found.push(problem(
                ProblemKind::ArtifactMissing,
                path,
                "the EROFS image of the layer is not there",
            ));
            return found;
        }
        Err(e) => {
            found.push(problem(
                ProblemKind::ArtifactUnreadable,
                path,
                format!("cannot stat the EROFS image of the layer: {e}"),
            ));
            return found;
        }
    };
    if meta.permissions().mode() & 0o222 != 0 {
        found.push(problem(
            ProblemKind::ArtifactWritable,
            path,
            "the EROFS image of the layer is not read-only",
        ));
    }
    // (measured and read through one descriptor, opened as the monitor
    // opens the images it mounts; let go for a forked copy too when the
    // check is done with it: a layer that is removed next is not in use)
    let file = match cfs::read_checked_layer_image(path, &[recorded.to_string()], false) {
        Ok(f) => f,
        Err(e) => {
            found.push(problem(
                ProblemKind::ArtifactIdMismatch,
                path,
                e.to_string(),
            ));
            return found;
        }
    };
    if !full {
        return found;
    }
    // (in the algorithm of the digest the layer records)
    let alg = recorded
        .parse::<Digest>()
        .map_or(Algorithm::Sha256, |d| d.alg());
    if let Some((threshold, extents)) = held {
        found.extend(held_problems(
            path,
            file.file(),
            alg,
            recorded,
            threshold,
            toc,
            extents,
        ));
        return found;
    }
    let mut bytes = Vec::new();
    if let Err(e) = std::io::Read::read_to_end(&mut file.file(), &mut bytes) {
        found.push(problem(
            ProblemKind::ArtifactUnreadable,
            path,
            format!("cannot read the EROFS image of the layer: {e}"),
        ));
        return found;
    }
    let digest = velarx_storage::composefs_digest_of(alg, &bytes);
    if digest != recorded {
        found.push(problem(
            ProblemKind::ArtifactIdMismatch,
            path,
            format!(
                "the EROFS image has the fs-verity digest {digest}, its layer records {recorded}"
            ),
        ));
    }
    if let Some(toc) = toc {
        match velarx_fuse::layer_erofs::layer_image(&toc.entries) {
            Ok(made) if *made.image != *bytes => found.push(problem(
                ProblemKind::ArtifactDiffers,
                path,
                "the EROFS image is not the one the table of contents of the layer makes",
            )),
            Ok(_) => {}
            Err(e) => found.push(problem(
                ProblemKind::ArtifactUnreadable,
                path,
                format!("the table of contents of the layer makes no image: {e}"),
            )),
        }
    }
    found
}

/// The fs-verity digest of `len` bytes of `file` from `offset`, read in
/// pieces of a MiB.
fn verity_of_range(
    file: &std::fs::File,
    alg: Algorithm,
    offset: u64,
    len: u64,
) -> std::io::Result<Digest> {
    use std::os::unix::fs::FileExt;
    let mut hasher = velarx_storage::VerityHasher::new(alg);
    let mut piece = vec![0; 1 << 20];
    let mut done = 0;
    while done < len {
        let n = piece.len().min((len - done) as usize);
        file.read_exact_at(&mut piece[..n], offset + done)?;
        hasher.update(&piece[..n]);
        done += n as u64;
    }
    Digest::parse_fsverity(&hasher.finish()).map_err(std::io::Error::other)
}

/// What is wrong with the image `file` (at `path`, recorded as `recorded`)
/// of a layer that holds the files of its table of contents up to
/// `threshold` itself, at `extents`: the image, then each of those files,
/// against its digest.
fn held_problems(
    path: &Path,
    file: &std::fs::File,
    alg: Algorithm,
    recorded: &str,
    threshold: i64,
    toc: Option<&Toc>,
    extents: &[velarx_db::InlinedFile],
) -> Vec<Problem> {
    let mut found = Vec::new();
    let mut bad = |kind, message: String| found.push(problem(kind, path, message));
    match file
        .metadata()
        .and_then(|m| verity_of_range(file, alg, 0, m.len()))
    {
        Ok(digest) if digest.plain() != recorded => bad(
            ProblemKind::ArtifactIdMismatch,
            format!(
                "the EROFS image has the fs-verity digest {}, its layer records {recorded}",
                digest.plain()
            ),
        ),
        Ok(_) => {}
        Err(e) => bad(
            ProblemKind::ArtifactUnreadable,
            format!("cannot read the EROFS image of the layer: {e}"),
        ),
    }
    let held = toc.iter().flat_map(|t| &t.entries).filter(|e| {
        e.entry_type == velarx_storage::TocEntryType::Reg
            && velarx_types::holds_inline(threshold, e.size)
    });
    let mut seen = std::collections::HashSet::new();
    let places: std::collections::HashMap<_, _> = extents.iter().map(|x| (&x.digest, x)).collect();
    for (name, digest) in held.filter_map(|e| Some((&e.name, e.verity()?))) {
        if !seen.insert(digest.clone()) {
            continue;
        }
        let Some(extent) = places.get(&digest) else {
            bad(
                ProblemKind::ObjectMissing,
                format!(
                    "the EROFS image of the layer does not say where it holds `{name}` ({digest})"
                ),
            );
            continue;
        };
        match verity_of_range(file, alg, extent.offset, extent.size) {
            Ok(got) if got.to_string() != digest => bad(
                ProblemKind::ObjectDiffers,
                format!(
                    "the file `{name}` the EROFS image of the layer holds has the fs-verity digest {got}, its table of contents says {digest}"
                ),
            ),
            Ok(_) => {}
            Err(e) => bad(
                ProblemKind::ObjectDiffers,
                format!("cannot read the file `{name}` the EROFS image of the layer holds: {e}"),
            ),
        }
    }
    found
}

impl ComposefsDriver {
    pub(super) fn measure_layers(&self, layers: &[LayerRecord]) -> DriverResult<Vec<LayerKey>> {
        use std::os::unix::fs::OpenOptionsExt;
        let stores = self.stores();
        let stores: Vec<&Path> = stores.iter().map(PathBuf::as_path).collect();
        Ok(layers
            .iter()
            .filter_map(|l| {
                let recorded = l.erofs.clone()?;
                let (path, _) = cfs::find_layer_image(&stores, &l.key.file_stem())?;
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&path)
                    .ok()?;
                cfs::measure_layer_image(&file, &path, &[recorded], true)
                    .ok()
                    .flatten()
                    .map(|_| l.key)
            })
            .collect())
    }

    pub(super) async fn check_layers(
        &self,
        image: &ImageRecord,
        layers: &[LayerRecord],
        full: bool,
    ) -> DriverResult<Vec<Problem>> {
        let mut tocs = Vec::with_capacity(layers.len());
        let mut held = Vec::with_capacity(layers.len());
        for l in layers {
            // (a table that cannot be read is no table: the layer's problems
            // say so)
            let toc = velarx_content::pull::stored::stored_toc(&self.db, &l.key)
                .await
                .ok()
                .flatten();
            tocs.push(toc);
            held.push(match l.inline {
                0 => None,
                inline => {
                    let files = self.db.layer_inlined_files(&l.key).await.map_err(|e| {
                        DriverError::storage(
                            NAME,
                            format!("the files the layer {} holds: {e}", l.key),
                        )
                    })?;
                    Some((inline, files))
                }
            });
        }
        let mut dirs = self.stores();
        // (the images of the layers of a pull in progress are in the
        // staging area)
        dirs.push(self.staging().objects_stand_in());
        let self_dirs = dirs.clone();
        let recorded_erofs: Vec<Option<String>> = layers.iter().map(|l| l.erofs.clone()).collect();
        let recorded_algs: Vec<Algorithm> = layers.iter().map(|l| l.key.digest().alg()).collect();
        let keys: Vec<LayerKey> = layers.iter().map(|l| l.key).collect();
        let layers: Vec<(String, Option<String>)> = layers
            .iter()
            .map(|l| (l.key.file_stem(), l.erofs.clone()))
            .collect();
        let manifest = serde_json::from_str::<OciManifest>(&image.manifest).ok();
        // the digests the manifest states for the layers, against the
        // images the records have (lazy or not: the image needs no file)
        let mut stated = Vec::new();
        if let Some(m) = &manifest {
            let dirs: Vec<&Path> = self_dirs.iter().map(PathBuf::as_path).collect();
            let total = m.layers.len();
            for ((i, d), (stem, _)) in m.layers.iter().enumerate().zip(&layers) {
                let path = cfs::find_layer_image(&dirs, stem)
                    .map(|(p, _)| p)
                    .unwrap_or_else(|| cfs::layer_image_path(&self_dirs[0], stem));
                let recorded = recorded_erofs.get(i).cloned().flatten();
                let found = match seal::layer_digests(d) {
                    None if self.options.digests == ComposefsDigests::Require => Some((
                        ProblemKind::AnnotationMissing,
                        format!(
                            "layer {} of {total} ({}) states no EROFS digest of ours ({}), and [storage] composefs_digests is \"require\"",
                            i + 1,
                            d.digest,
                            seal::LAYER_EROFS_ANNOTATION
                        ),
                    )),
                    // (a list with none of ours is another writer's: it is
                    // a problem only where the digests are required)
                    Some(list) => match recorded {
                        Some(r)
                            if !list.iter().any(|d| d.plain() == r)
                                && self.options.digests == ComposefsDigests::Require =>
                        {
                            Some((
                                ProblemKind::AnnotationMismatch,
                                format!(
                                    "layer {} of {total} ({}): its EROFS image has the fs-verity digest {r}, the manifest says {} ({})",
                                    i + 1,
                                    d.digest,
                                    list.iter().map(Digest::plain).collect::<Vec<_>>().join(", "),
                                    seal::LAYER_EROFS_ANNOTATION
                                ),
                            ))
                        }
                        _ => None,
                    },
                    None => None,
                };
                if let Some((kind, message)) = found {
                    stated.push(Problem {
                        repair: false,
                        ..problem(kind, &path, message)
                    });
                }
            }
        }
        let sealed = manifest
            .as_ref()
            .and_then(|m| seal::expected(m).ok())
            .and_then(|stated| {
                // (the digest of the algorithm of the layers, as the pull
                // checked it; a mixed image has none to check)
                stated
                    .into_iter()
                    .find(|(a, _)| recorded_algs.iter().all(|r| r == a))
            });
        let (store, db, staging) = (
            self.store.clone(),
            self.db.clone(),
            self.staging_dir.clone(),
        );
        tokio::task::spawn_blocking(move || {
            let mut found = Vec::new();
            let refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
            for ((((stem, recorded), toc), held), key) in
                layers.iter().zip(&tocs).zip(&held).zip(&keys)
            {
                let path = cfs::find_layer_image(&refs, stem)
                    .map(|(p, _)| p)
                    .unwrap_or_else(|| cfs::layer_image_path(&dirs[0], stem));
                found.extend(
                    layer_problems(
                        &path,
                        recorded.as_deref(),
                        toc.as_ref(),
                        held.as_ref().map(|(n, x)| (*n, x.as_slice())),
                        full,
                    )
                        .into_iter()
                        .map(|p| Problem {
                            layer: Some(*key),
                            ..p
                        }),
                );
            }
            if let (Some((alg, want)), true) = (&sealed, full) {
                // (the image of a layer that holds files is not made of objects)
                let all: Option<Vec<&Toc>> = tocs
                    .iter()
                    .zip(&held)
                    .map(|(toc, held)| toc.as_ref().filter(|_| held.is_none()))
                    .collect();
                if let Some(all) = all {
                    let open = |key: &str, size| {
                        objects::open_object(NAME, &db, &store, &staging, key, size)
                            .map_err(DriverError::into_io)
                    };
                    if let Ok((_, id)) = velarx_fuse::canonical::image_of(*alg, &all, &open) {
                        if id != *want {
                            found.push(problem(
                                ProblemKind::ArtifactSealMismatch,
                                store.root(),
                                format!("the merged EROFS of the layers has the digest {id}, the manifest says {want}"),
                            ));
                        }
                    }
                }
            }
            found.extend(stated);
            found
        })
        .await
        .map_err(join_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_driver::composefs::tests::util::held_layer;
    use crate::storage_driver::ProblemKind;

    /// The image of a layer that holds files is read in pieces and each file
    /// it holds is hashed against its table of contents: whole it passes, a
    /// byte changed in a file is found (in the image and in the file), and a
    /// quick check does not read.
    #[test]
    fn a_damaged_file_a_layer_image_holds_is_found() {
        let tmp = tempfile::tempdir().unwrap();
        let (path, toc, extents, recorded) = held_layer(tmp.path());
        let check = |full| {
            layer_problems(
                &path,
                Some(&recorded),
                Some(&toc),
                Some((-1, &extents)),
                full,
            )
            .into_iter()
            .map(|p| p.kind)
            .collect::<Vec<_>>()
        };
        assert!(check(true).is_empty());
        let big = extents.iter().max_by_key(|e| e.size).unwrap();
        let mut image = std::fs::read(&path).unwrap();
        image[(big.offset + big.size / 2) as usize] ^= 0xff;
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, &image).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o444))
            .unwrap();
        assert!(check(false).is_empty());
        assert_eq!(
            check(true),
            [ProblemKind::ArtifactIdMismatch, ProblemKind::ObjectDiffers]
        );
    }
}
