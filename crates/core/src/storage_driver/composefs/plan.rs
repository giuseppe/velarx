// SPDX-License-Identifier: Apache-2.0
//! What a mount is made of: the images of the layers, the objects and the owners, and
//! whether the driver mounts it (`mount_plan`).
//!
//! The decisions of the plan are `velarx_mount_core::driver`'s; the pure functions here, which
//! read nothing of the host, are `image_owners`, `fsverity_of`, `verity_word` and
//! `no_verity_refusal`.  `layer_images` and
//! `mount_plan` look at the files of the images, and `unmeasurable` opens the first one.

use crate::storage_driver::composefs::{missing_image, no_open_files, ComposefsDriver, NAME};
use crate::storage_driver::{
    DriverError, DriverErrorKind, DriverResult, MountRequest, Mountable, Planned, Purpose, Remedy,
};
use std::path::{Path, PathBuf};
use tracing::debug;
use velarx_config::ComposefsDigests;
use velarx_db::LayerRecord;
use velarx_fuse::composefs::{self as cfs};
use velarx_mount_core::driver::{self, Fsverity, OverlayVerity, Refusal};
use velarx_storage::VerityMode;

/// What the store does with fs-verity, as the plan reads it.
pub(super) fn fsverity_of(mode: VerityMode) -> Fsverity {
    match mode {
        VerityMode::Off => Fsverity::Off,
        VerityMode::On => Fsverity::On,
        VerityMode::Require => Fsverity::Require,
    }
}

/// The `verity=` option of the overlay, as the mount says it.
fn verity_word(verity: OverlayVerity) -> &'static str {
    match verity {
        OverlayVerity::Off => "off",
        OverlayVerity::On => "on",
        OverlayVerity::Require => "require",
    }
}

/// The files of a layer image, as `layer_images` finds them: the image and its
/// index.
pub(super) type ImageFiles = (PathBuf, PathBuf);

/// The owners of the files of the layers (uids, gids), as their records say.
fn image_owners(layers: &[LayerRecord]) -> (Vec<u32>, Vec<u32>) {
    let mut uids = std::collections::BTreeSet::new();
    let mut gids = std::collections::BTreeSet::new();
    for l in layers {
        if let Some((u, g)) = l.owners.as_deref().and_then(cfs::parse_owners) {
            uids.extend(u);
            gids.extend(g);
        }
    }
    (uids.into_iter().collect(), gids.into_iter().collect())
}

/// The digests an enforced start holds the image of a layer to.
pub(super) struct Enforced<'a> {
    /// The fs-verity digests of the manifest for the layer: one of them.
    pub(super) accepted: &'a [String],
    pub(super) purpose: Purpose,
    /// The layer, from 1.
    pub(super) layer: usize,
}

/// What a container's mount is made of: the images of the layers of its
/// image, the objects and the owners.
pub(super) struct Layout {
    /// The images of its layers, the lowest first.
    pub(super) layers: Vec<LayerFiles>,
    /// The id of the image.
    pub(super) image_id: String,
    /// The startup profile of the image (`profile_path`).
    pub(super) profile: PathBuf,
    /// The owners of the files of the layers (uids, gids), which the mapping
    /// of a user namespace must cover.
    pub(super) owners: (Vec<u32>, Vec<u32>),
    /// Every file of the image is in the store.
    pub(super) complete: bool,
    /// The objects of the store: the data-only layer.
    pub(super) objects: PathBuf,
    /// The objects of the read-only image stores: data-only layers under it,
    /// in their order.
    pub(super) more_objects: Vec<PathBuf>,
    /// The staging directory of the store (`staging`) when the image is one
    /// that is being pulled: the staging directories of its layers
    /// (`layers/<stem>/files`) are its data-only layers after the objects.
    pub(super) staging: Option<PathBuf>,
    /// The `verity` option of the overlay as root: off, on or require.
    pub(super) verity: String,
}

/// The EROFS image of a layer and its index.
pub(super) struct LayerFiles {
    /// The key of the layer, for the fetches of the files it lacks.
    pub(super) layer: String,
    pub(super) image: PathBuf,
    pub(super) index: PathBuf,
}

/// What the driver makes of a request for a mount (`mount_plan`).
pub(super) struct Prepared {
    /// What the mount is made of.
    pub(super) m: Layout,
    /// The driver mounts it with the kernel: this process is root, the files
    /// of the image are all in the store, the kernel mounts an EROFS image
    /// from a file, the mapping of a user namespace covers its owners.  Else
    /// the FUSE server serves the layers.
    pub(super) kernel: bool,
    /// The layers are mounted with the mapping of the container's user
    /// namespace (idmapped mounts): it maps every owner of the image.
    pub(super) idmapped: bool,
}

/// The files the EROFS images of the layers of the store hold themselves
/// (`layers.inline`): where each is, found by its digest.
/// Why enforced digests refuse an image whose `first` layer image has no
/// fs-verity: the store named is the one that holds that image
/// (`<store>/composefs/layer-*.erofs`), which may be an additional store
/// and not the one whose pool is `own`.
pub(super) fn no_verity_refusal(first: Option<&Path>, own: &Path) -> String {
    let store = first
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap_or_else(|| cfs::root_of(own));
    format!(
        "the digests of the EROFS images are enforced and the image {} has no fs-verity (its store, {}, needs a file system with fs-verity)",
        first.map(|i| i.display().to_string()).unwrap_or_default(),
        store.display()
    )
}

impl ComposefsDriver {
    /// The images of the layers of `image_id` (the image, its index), from
    /// the store that has each: an error when one is missing.
    pub(super) fn layer_images(
        &self,
        image_id: &str,
        layers: &[LayerRecord],
    ) -> DriverResult<Vec<ImageFiles>> {
        // (the images of the layers of an image being pulled are in the
        // staging area until their layer is committed)
        let mut dirs = self.stores();
        dirs.push(self.staging().objects_stand_in());
        let dirs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
        layers
            .iter()
            .map(|l| {
                if l.erofs.is_none() {
                    return Err(missing_image(image_id, &l.key, "is not recorded"));
                }
                cfs::find_layer_image(&dirs, &l.key.file_stem()).ok_or_else(|| {
                    missing_image(
                        image_id,
                        &l.key,
                        format!("is in none of the stores {}", self.store_names()),
                    )
                })
            })
            .collect()
    }

    /// What the root file system of a container of the image of the request,
    /// or an image mounted in it, is made of: the images of its layers, the
    /// objects and the owners, and whether the driver mounts it.  Costs
    /// O(layers), never O(files).  `at_start`: the plan is for a start, not
    /// for the create of a container (see the check of the enforced digests
    /// below).
    pub(super) fn mount_plan(
        &self,
        req: &MountRequest<'_>,
        at_start: bool,
    ) -> DriverResult<Prepared> {
        let MountRequest {
            image,
            layers,
            mapping,
            verity,
            ..
        } = req;
        let (image, layers) = (*image, *layers);
        let files = self.layer_images(&image.id, layers)?;
        let has_verity = files
            .first()
            .is_some_and(|(image, _)| velarx_fuse::view::layer_image_has_verity(image));
        let first_image = files.first().map(|(image, _)| image.clone());
        let asked = verity.enforced();
        let digests_require = self.options.digests == ComposefsDigests::Require;
        let fsverity = fsverity_of(self.fsverity);
        let complete = !image.is_lazy;
        let objects = self.objects_dirs();
        // (the data-only layers: the objects of the stores, and the files
        // fetched for each layer of a lazy image; the pull refused more)
        let limit = Self::capabilities_of()
            .max_image_layers(objects.len(), !complete)
            .unwrap_or(usize::MAX);
        // The owners of the files must be shown: the mapping of the container's
        // user namespace, or else the ids the engine has, covers every owner
        // of the image or the image does not start (squashed owners are shown
        // as the root of the container).  The driver says so itself, at the
        // create of the container and at each start, whoever would mount it.
        let owners = image_owners(layers);
        let owners_why = req
            .mapping
            .or(req.translate)
            .and_then(|t| t.unmapped_owners_error(&owners));
        // (the probes are made only where the plan reads them; the image is
        // opened only when the plan would refuse for want of fs-verity, as
        // the answer then depends on it)
        let mut ask = driver::Ask {
            at_start,
            asked,
            digests_require,
            complete,
            layers: layers.len(),
            limit,
            native_ok: self.options.enabled.is_ok()
                && self.options.kernel_mount.is_ok()
                && !req.container.is_for_caller(),
            mapping: mapping.is_some(),
            squash: mapping.is_some_and(|t| t.squash),
            owners_unmapped: owners_why.is_some(),
            has_verity,
            unmeasurable: true,
            fsverity,
            store_has_verity: driver::reads_store(asked, digests_require, fsverity)
                && self.store_has_verity(),
        };
        let mut answer = driver::plan(&ask);
        if answer == Err(Refusal::NoVerity)
            && driver::reads_unmeasurable(at_start, asked, digests_require, has_verity)
        {
            ask.unmeasurable = Self::unmeasurable(first_image.as_deref());
            answer = driver::plan(&ask);
        }
        let planned = answer.map_err(|why| match why {
            // (the kernel cannot check the files an image lacks, and nothing
            // else would: the files of a lazy image come as the container
            // reads them.  The engine refuses it first, with the reason it
            // enforces (the node's `require` or `--security-opt
            // verity=enforce`), at the create and at the start; this is the
            // driver's own word at a start, for a caller that did not)
            Refusal::Lazy => DriverError::of(
                NAME,
                DriverErrorKind::DigestEnforced,
                format!(
                    "image {}: the digests are enforced and the image is not all in the store (a lazy pull): the overlay cannot check the files it lacks; let it be fetched whole first",
                    image.id
                ),
            ),
            Refusal::TooManyLayers => DriverError::storage(
                NAME,
                format!(
                    "image {}: its {} layers are more than the {limit} the overlay of a container takes with the data-only layers of the {} stores{}",
                    image.id,
                    layers.len(),
                    objects.len(),
                    if complete { "" } else { " and of the files fetched for each layer of an image that is not all in the store" },
                ),
            ),
            Refusal::OwnersUnmapped => {
                DriverError::storage(NAME, owners_why.unwrap_or_default())
            }
            // (a start measures every image strictly (`mount`) and says what
            // is wrong with an image that has none, when the file system
            // takes fs-verity; the create is refused here, with the store
            // named)
            Refusal::NoVerity => DriverError::of(
                NAME,
                DriverErrorKind::DigestEnforced,
                no_verity_refusal(first_image.as_deref(), self.store.root()),
            ),
        })?;
        if !complete {
            // (the profile a container of the image records is saved next to
            // the records of the store: the directory is there before the
            // first layer is committed)
            if let Some(dir) = cfs::profile_path(self.store.root(), &image.id).parent() {
                std::fs::create_dir_all(dir).map_err(|e| DriverError::io(NAME, e))?;
            }
        }
        if mapping.is_some() && !planned.kernel && ask.native_ok && complete {
            debug!(
                "Image {}: FUSE root file system: unmapped owners are squashed",
                image.id
            );
        }
        let m = Layout {
            layers: layers
                .iter()
                .zip(files)
                .map(|(l, (image, index))| LayerFiles {
                    layer: l.key.to_string(),
                    image,
                    index,
                })
                .collect(),
            image_id: image.id.clone(),
            profile: cfs::profile_path(self.store.root(), &image.id),
            owners,
            complete,
            objects: objects[0].clone(),
            more_objects: objects[1..].to_vec(),
            staging: (!complete).then(|| self.staging_dir.clone()),
            verity: verity_word(planned.verity).to_string(),
        };
        Ok(Prepared {
            m,
            kernel: planned.kernel,
            idmapped: planned.idmapped,
        })
    }

    /// Whether the file system of the first image takes no
    /// fs-verity (or has blocks under 4096 bytes), whatever the image: the
    /// store cannot enforce digests.  False for an image that has none on a
    /// file system that does, or cannot be opened (the measure says why).
    fn unmeasurable(first: Option<&Path>) -> bool {
        first.is_some_and(|image| {
            cfs::read_layer_image(image).is_ok_and(|f| {
                matches!(
                    velarx_storage::measure_file(f.file()),
                    Err(velarx_storage::FsVerityError::NotSupported)
                ) || !rustix::fs::fstatfs(&f).is_ok_and(|s| s.f_bsize >= 4096)
            })
        })
    }

    /// How the root file system of a container of the image of the request,
    /// or an image mounted in it, is made, with no mount made.
    pub(super) fn plan(&self, req: &MountRequest<'_>) -> DriverResult<Planned> {
        self.mount_plan(req, false)?;
        Ok(Planned::overlay(req.mapping.is_some(), req.label.is_some()))
    }

    pub(super) fn image_files(
        &self,
        image_id: &str,
        layers: &[LayerRecord],
    ) -> DriverResult<Vec<std::fs::File>> {
        let paths: Vec<PathBuf> = self
            .layer_images(image_id, layers)?
            .into_iter()
            .map(|(image, _)| image)
            .collect();
        // (the view holds the image of each layer open, whose files it reads:
        // the limit is raised before the first is opened, or the view is
        // refused with nothing opened)
        let needed = velarx_base::hardening::open_files_needed(layers.len());
        velarx_base::hardening::ensure_open_files(needed)
            .map_err(|_| no_open_files(image_id, needed))?;
        paths
            .iter()
            .map(|p| {
                cfs::open_layer_image(p).map_err(|e| {
                    if velarx_runtime::imagemount::out_of_descriptors(&e) {
                        return no_open_files(image_id, needed);
                    }
                    DriverError::corrupt(
                        NAME,
                        format!("the EROFS images of the layers cannot be read: {e}"),
                        Remedy::Repair,
                    )
                })
            })
            .collect()
    }

    pub(super) fn mountable(&self, lazy: bool) -> DriverResult<Option<Mountable>> {
        let stores = self.objects_dirs().len();
        let caps = Self::capabilities_of();
        Ok(caps
            .max_layers
            .zip(caps.max_image_layers(stores, lazy))
            .map(|(overlay, limit)| Mountable {
                limit,
                overlay,
                stores,
                lazy,
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_driver::composefs::tests::util::{driver, entry, file};
    use crate::storage_driver::{LayerStore, Remedy};
    use std::path::Path;
    use velarx_db::{LayerKey, LayerRecord};
    use velarx_fuse::composefs::{self as cfs};
    use velarx_storage::Toc;
    use velarx_storage::TocEntryType;
    use velarx_types::ImageError;

    #[test]
    fn a_refusal_for_no_verity_names_the_store_of_the_image() {
        let own = cfs::pool_dir(Path::new("/var/lib/velarx"));
        let nfs = cfs::layer_image_path(&cfs::pool_dir(Path::new("/mnt/images")), "abc");
        let why = no_verity_refusal(Some(&nfs), &own);
        assert!(why.contains("its store, /mnt/images,"), "{why}");
        let why = no_verity_refusal(None, &own);
        assert!(why.contains("its store, /var/lib/velarx,"), "{why}");
    }

    /// The words of the `verity=` option are the kernel's.
    #[test]
    fn the_verity_of_the_overlay_is_said_as_the_kernel_reads_it() {
        assert_eq!(verity_word(OverlayVerity::Off), "off");
        assert_eq!(verity_word(OverlayVerity::On), "on");
        assert_eq!(verity_word(OverlayVerity::Require), "require");
    }

    /// An image of a layer that is not recorded, or not there, is said with
    /// the remedy of today's message, through the trait and as the error of
    /// the engine.
    #[tokio::test]
    async fn a_missing_image_of_a_layer_says_its_remedy() {
        let tmp = tempfile::tempdir().unwrap();
        let d = driver(tmp.path()).await;
        let toc = Toc {
            version: 1,
            entries: vec![entry("etc", TocEntryType::Dir), file("etc/f", 1)],
            tar_split_digest: None,
        };
        let key = LayerKey::Whole(format!("sha256:{}", "ab".repeat(32)).parse().unwrap());
        let layer = |erofs: Option<String>| LayerRecord {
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
            erofs,
            owners: None,
        };
        // not recorded
        let e = d.layer_images("1234", &[layer(None)]).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "image 1234: the EROFS image of the layer {key} is not recorded: {}",
                Remedy::Repair.text(false)
            )
        );
        assert_eq!(e.remedy(), Some(Remedy::Repair));
        assert!(matches!(ImageError::from(e), ImageError::Storage(_)));
        // recorded, and not there
        let recorded = layer(Some("sha256:00".into()));
        let e = d
            .layer_images("", std::slice::from_ref(&recorded))
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "the EROFS image of the layer {key} is in none of the stores {}: {}",
                d.store_names(),
                Remedy::Repair.text(false)
            )
        );
        let Err(e) = d.image_view("", &[recorded]) else {
            panic!("no view of an image that is not there")
        };
        assert!(e
            .to_string()
            .ends_with(": `velarx system check --repair` makes it again"));
        // made: found
        let made = d.make_images(vec![(key, toc)]).await.unwrap();
        let ready = layer(Some(made[&key].image_digest.clone()));
        assert_eq!(d.layer_images("", &[ready]).unwrap().len(), 1);
    }
}
