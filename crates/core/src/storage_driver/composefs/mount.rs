// SPDX-License-Identifier: Apache-2.0
//! The mount of the layers of an image: by the kernel, or by FUSE.

use crate::storage_driver::composefs::plan::{fsverity_of, Enforced, LayerFiles, Layout, Prepared};
use crate::storage_driver::composefs::{
    missing_image, no_open_files, ComposefsDriver, FsServer, NAME,
};
use crate::storage_driver::{
    DriverError, DriverErrorKind, DriverResult, Lower, Lowers, MountRequest, Purpose, Remedy, Root,
    Server, Unaccepted, VerityAsk,
};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;
use velarx_config::ComposefsDigests;
use velarx_db::{LayerKey, LayerRecord};
use velarx_fuse::composefs::{self as cfs};
use velarx_fuse::erofs_tree::Stubs;
use velarx_graph::objects::open_dir;
use velarx_mount_core::driver::{self, Held, HeldRefusal};

/// The error of a FUSE mount of the {what} of an image that cannot be served.
fn serve_failed(image_id: &str, what: &str) -> String {
    format!("image {image_id}: cannot serve the {what} by FUSE")
}

/// How an error names the mount of `purpose`.
fn purpose_name(purpose: Purpose) -> String {
    match purpose {
        Purpose::Root => "root file system".to_string(),
        Purpose::Volume { index } => format!("image mount {index}"),
    }
}

/// The descriptors the server of an image that is being pulled is
/// passed after the directories of the objects.
#[derive(Default)]
struct LazyFds {
    /// The index of each layer, the lowest first.
    indexes: Vec<std::os::fd::OwnedFd>,
    /// The directory of the startup profile.
    profile_dir: Option<std::os::fd::OwnedFd>,
}

/// Why the FUSE mount could not be made: the words, and whether
/// the process had no descriptors left to open what the mount is made of.
#[derive(Debug)]
struct ServeFailure {
    message: String,
    out_of_descriptors: bool,
}

impl ServeFailure {
    fn of_io(e: std::io::Error) -> Self {
        Self {
            out_of_descriptors: velarx_runtime::imagemount::out_of_descriptors(&e),
            message: e.to_string(),
        }
    }

    fn of_io_in(what: &str, e: std::io::Error) -> Self {
        let mut failure = Self::of_io(e);
        failure.message = format!("{what}: {}", failure.message);
        failure
    }
}

impl From<String> for ServeFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            out_of_descriptors: false,
        }
    }
}

impl From<&str> for ServeFailure {
    fn from(message: &str) -> Self {
        message.to_string().into()
    }
}

impl ComposefsDriver {
    /// The layers of the request at this start, for the engine to make the
    /// overlay of: the detached mounts of the EROFS images of the layers
    /// (idmapped for a container with a user namespace) and of the directories
    /// of the objects, or a FUSE file system.
    ///
    /// Each image is opened once, as a name that is no link, and measured on
    /// that descriptor, which is the one mounted or served.
    /// The digests that name it are the fs-verity digest the engine recorded
    /// for it at the pull (from the table of contents of the layer), or, when
    /// the digests are enforced, the lists of the manifest for its layer,
    /// strictly: an image that has none of them, that cannot be measured, or
    /// that has no list is refused, and the overlay has `verity=require` so
    /// that the kernel checks the digest of every file it opens.  An image
    /// that is not the one named is refused, not mounted (an image without
    /// fs-verity, on a file system without it, passes unmeasured when the
    /// digests are not enforced).  The answer of an enforced mount says what
    /// the driver measured (`Rootfs::measured`).  A kernel mount that fails
    /// after these checks is not tried again: FUSE serves the layers (a root
    /// engine's fallback), and a server that cannot start or answer is an
    /// error with its reason (when the mount is used).
    pub(super) fn mount(&self, req: &MountRequest<'_>) -> DriverResult<Root> {
        let prepared = self.mount_plan(req, true)?;
        let given = match req.verity {
            VerityAsk::Off => 0,
            VerityAsk::Enforce { accepted } => accepted.len(),
        };
        let digests_require = self.options.digests == ComposefsDigests::Require;
        let kind = driver::held(req.verity.enforced(), digests_require, given, req.layers.len())
            .map_err(|why| match why {
                // (the engine enforces the digests where the store says so: a
                // start that does not would mount images measured against
                // nothing of the manifest)
                HeldRefusal::NotGiven => DriverError::of(
                    NAME,
                    DriverErrorKind::DigestEnforced,
                    format!(
                        "image {}: [storage] composefs_digests is \"require\" and the start gave no digests of the manifest to measure its layers against",
                        req.image.id
                    ),
                ),
                HeldRefusal::Count => DriverError::storage(
                    NAME,
                    format!(
                        "image {}: {given} lists of digests for its {} layers",
                        req.image.id,
                        req.layers.len()
                    ),
                ),
            })?;
        let lists = match (kind, req.verity) {
            (Held::OnePerLayer, VerityAsk::Enforce { accepted }) => Some(accepted),
            _ => None,
        };
        // (the descriptors of the layers: the limit is raised before the first
        // is opened, or the mount is refused with nothing opened)
        // (with those of the other mounts that wait to be served)
        let needed = velarx_base::hardening::open_files_needed(req.layers.len())
            + velarx_wire::fsserve::waiting_descriptors();
        velarx_base::hardening::ensure_open_files(needed)
            .map_err(|_| no_open_files(&req.image.id, needed))?;
        // (the top layer first, as the overlay lists them)
        let measured = prepared
            .m
            .layers
            .iter()
            .zip(req.layers)
            .enumerate()
            .rev()
            .map(|(i, (l, record))| {
                let enforced = lists.map(|lists| Enforced {
                    accepted: &lists[i],
                    purpose: req.purpose,
                    layer: i + 1,
                });
                self.measured_image(&req.image.id, needed, l, record, enforced)
            })
            .collect::<DriverResult<Vec<_>>>()?;
        let (images, digests): (Vec<_>, Vec<_>) = measured.into_iter().unzip();
        let what = purpose_name(req.purpose);
        let mapped = req.mapping.is_some();
        let kernel = match prepared.kernel {
            true => match self.kernel_lowers(req, &prepared, &images) {
                Ok(lowers) => Some(lowers),
                // (the FUSE mount takes as many descriptors again: no other
                // way to mount it)
                Err(e) if velarx_runtime::imagemount::out_of_descriptors(&e) => {
                    return Err(no_open_files(&req.image.id, needed))
                }
                Err(e) => {
                    info!(
                        "Image {}: the kernel mount of the {what} failed, FUSE serves it: {e}",
                        req.image.id
                    );
                    None
                }
            },
            false => None,
        };
        let mut lowers = match kernel {
            Some(lowers) => lowers,
            None => self
                .served_lowers(req, &prepared, images, mapped)
                .map_err(|e| {
                    if e.out_of_descriptors {
                        return no_open_files(&req.image.id, needed);
                    }
                    DriverError::storage(
                        NAME,
                        format!("{}: {}", serve_failed(&req.image.id, &what), e.message),
                    )
                })?,
        };
        lowers.measured =
            driver::measures(kind).then(|| digests.into_iter().rev().flatten().collect());
        Ok(Root::Lowers(lowers))
    }

    /// The EROFS image `l` of the layer `record`, opened as a name that is no
    /// link and measured on that descriptor (`mount`), with the digest it
    /// measured: against the lists of the manifest when the digests are
    /// enforced (`enforced`; an image none of them accept is an error that
    /// says the layer, [`Unaccepted`]), else against the digest the engine
    /// recorded for it.  Strictly (an image without fs-verity is refused)
    /// when the digests are enforced or the store requires fs-verity: the
    /// overlay then requires the digests of the files the image names, which
    /// are only as good as the image.
    fn measured_image(
        &self,
        image_id: &str,
        needed: u64,
        l: &LayerFiles,
        record: &LayerRecord,
        enforced: Option<Enforced<'_>>,
    ) -> DriverResult<(std::fs::File, Option<String>)> {
        let fsverity = fsverity_of(self.fsverity);
        let recorded;
        let (accepted, strict) = match &enforced {
            Some(e) => (e.accepted, driver::strict(Held::OnePerLayer, fsverity)),
            None => {
                recorded = [record
                    .erofs
                    .clone()
                    .ok_or_else(|| missing_image(image_id, &record.key, "is not recorded"))?];
                (&recorded[..], driver::strict(Held::Recorded, fsverity))
            }
        };
        // (no descriptor or memory left is not the image's fault: the layer
        // is neither broken on the chain of trust nor to repair)
        let exhausted = |e: &std::io::Error| {
            velarx_runtime::imagemount::out_of_descriptors(e)
                || velarx_runtime::imagemount::out_of_system_files(e)
        };
        let failed = |e: std::io::Error| {
            if velarx_runtime::imagemount::out_of_descriptors(&e) {
                return no_open_files(image_id, needed);
            }
            if velarx_runtime::imagemount::out_of_system_files(&e) {
                return DriverError::storage(
                    NAME,
                    format!("image {image_id}: layer {}: {e}", record.key),
                );
            }
            if e.kind() == std::io::ErrorKind::NotFound {
                return missing_image(image_id, &record.key, "is not there");
            }
            if cfs::is_layer_busy(&e) {
                return DriverError::of(NAME, DriverErrorKind::Busy, e.to_string());
            }
            DriverError::corrupt(
                NAME,
                format!("image {image_id}: layer {}: {e}", record.key),
                Remedy::Repair,
            )
        };
        // (the layer whose image is none of the accepted ones, with the
        // digest it has, when the digests are enforced)
        let refused = |e: std::io::Error, file: Option<&std::fs::File>| match &enforced {
            Some(en) if !exhausted(&e) => failed(e).with_unaccepted(Unaccepted {
                purpose: en.purpose,
                layer: en.layer,
                found: file.and_then(cfs::layer_image_digest),
            }),
            _ => failed(e),
        };
        let file = cfs::open_layer_image(&l.image).map_err(|e| refused(e, None))?;
        match cfs::measure_layer_image(&file, &l.image, accepted, strict) {
            Ok(got) => Ok((file, got)),
            Err(e) => {
                let e = refused(e, Some(&file));
                // (nothing was handed it: let go also for the copy a
                // process forked meanwhile has)
                drop(velarx_sys::flock::Held::new(file));
                Err(e)
            }
        }
    }

    /// The kernel mounts of `m` from the measured `images` (the top layer
    /// first): the EROFS images and the objects, the mapping on all for a
    /// container with a user namespace.
    fn kernel_lowers(
        &self,
        req: &MountRequest<'_>,
        p: &Prepared,
        images: &[std::fs::File],
    ) -> std::io::Result<Lowers> {
        use velarx_runtime::imagemount::{lease, mount_erofs, Parts};
        let m = &p.m;
        // (overlayfs takes no file system twice: an image the manifest has
        // again is one lower layer, the topmost, as the copy below it adds
        // nothing)
        let mut metas = Vec::new();
        let mut mounted = Vec::new();
        for image in images {
            let meta = mount_erofs(image, self.options.superblock_share)?;
            let dev = rustix::fs::fstat(&meta)?.st_dev;
            if !mounted.contains(&dev) {
                mounted.push(dev);
                metas.push(meta);
            }
        }
        let data = std::iter::once(&m.objects)
            .chain(&m.more_objects)
            .map(|dir| open_dir(dir))
            .collect::<std::io::Result<Vec<_>>>()?;
        let mut parts = Parts::new(metas, data)?;
        if p.idmapped {
            let t = req
                .mapping
                .ok_or_else(|| std::io::Error::other("an idmapped image without a mapping"))?;
            parts.idmapped(t)?;
        }
        let lower = |mount| Lower {
            mount: Arc::new(mount),
            sub: String::new(),
            mapped: p.idmapped,
        };
        Ok(Lowers {
            lowers: parts.metas.into_iter().map(lower).collect(),
            datas: parts.files.into_iter().map(lower).collect(),
            verity: m.verity.clone(),
            stubs: Stubs::Every,
            measured: None,
            server: None,
            // (the mounts do not hold the locks of the images)
            lease: Some(lease(images)?),
        })
    }

    /// The layers served by FUSE for `req`: the engine mounts the file system
    /// and opens what the server reads, the measured `images` (the top layer
    /// first) and what a lazy image needs, into a job ([`velarx_wire::fsserve::FsJob`]) that whoever makes the
    /// overlay has served; a directory of the mount for each layer and the
    /// data-only layers.
    fn served_lowers(
        &self,
        req: &MountRequest<'_>,
        p: &Prepared,
        images: Vec<std::fs::File>,
        mapped: bool,
    ) -> Result<Lowers, ServeFailure> {
        use std::os::fd::AsFd;
        use velarx_composefs::serve;
        let server = &self.options.server;
        let translate = req
            .translate
            .ok_or("the request does not say how the owners are shown")?;
        let m = &p.m;
        // the data-only layers: the objects of the stores, and for an image
        // that is being pulled the staging directories of its layers, in
        // the order of the layers
        let files: Vec<PathBuf> = match &m.staging {
            Some(dir) => {
                let area = velarx_content::pull::staged::Staging::new(dir);
                m.layers
                    .iter()
                    .filter_map(|l| LayerKey::parse(&l.layer))
                    .map(|k| area.layer_files(&k))
                    .collect()
            }
            None => Vec::new(),
        };
        for f in &files {
            std::fs::create_dir_all(f).map_err(|e| format!("{}: {e}", f.display()))?;
        }
        let data = std::iter::once(&m.objects)
            .chain(&m.more_objects)
            .chain(&files)
            .map(|dir| open_dir(dir))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(ServeFailure::of_io)?;
        let (lazy, lazy_fds) = match m.complete {
            true => (None, LazyFds::default()),
            false => {
                let (spec, fds) = self.lazy_spec(server, m)?;
                (Some(spec), fds)
            }
        };
        let userxattr = velarx_base::ids::in_user_namespace().map_err(|e| e.to_string())?;
        let stubs =
            velarx_runtime::monitor::followed_stubs(userxattr, m.layers.len(), &server.run_root)
                .map_err(ServeFailure::of_io)?;
        let spec = serve::Spec {
            layers: m.layers.iter().map(|l| l.layer.clone()).collect(),
            owners: m.owners.clone(),
            store: self.store.root().to_path_buf(),
            more_stores: self.store.additional().to_vec(),
            translate: translate.clone(),
            userxattr,
            verity: m.verity.clone(),
            enforce: req.verity.enforced(),
            lowest_stubs: stubs == Stubs::Lowest,
            lazy,
        };
        let overlay = serve::overlay_plan(&spec, &data);
        // (the mount is made here, and `/dev/fuse` goes to the server: every
        // user may use it, the ids being the container's)
        let (mount, device) = velarx_fuse::detached::fuse_mount("velarx", true)
            .map_err(|e| ServeFailure::of_io_in("cannot mount the FUSE file system", e))?;
        let mount = Arc::new(mount);
        let lower = |sub: String| Lower {
            mount: mount.clone(),
            sub,
            mapped,
        };
        let datas = match overlay.through_fuse {
            true => vec![lower(velarx_fuse::erofs_tree::DATA_DIR.to_string())],
            // (the directories of the objects are of this namespace: the
            // overlay takes them as mounts of their own)
            // (each closed once it is cloned: the descriptors of a layer
            // are counted, `open_files_needed`)
            false => data
                .into_iter()
                .map(|d| {
                    Ok(Lower {
                        mount: Arc::new(velarx_runtime::imagemount::clone_fd(d.as_fd())?),
                        sub: String::new(),
                        mapped: false,
                    })
                })
                .collect::<std::io::Result<_>>()
                .map_err(ServeFailure::of_io)?,
        };
        // (the server takes `/dev/fuse`, then the images, the lowest first;
        // it opens the files of the stores by their paths)
        let fds: Vec<_> = std::iter::once(device)
            .chain(images.into_iter().rev().map(Into::into))
            .chain(lazy_fds.indexes)
            .chain(lazy_fds.profile_dir)
            .collect();
        let id = req.container.id();
        let what = match req.purpose {
            Purpose::Root => "root".to_string(),
            Purpose::Volume { index } => format!("mount {index}"),
        };
        let job = velarx_wire::fsserve::FsJob {
            waiting: velarx_wire::fsserve::Waiting::of(&fds),
            provider: serve::NAME.to_string(),
            spec: serde_json::to_value(&spec).map_err(|e| e.to_string())?,
            fds,
            program: server.program.clone(),
            log: req.container.bundle().join(serve::LOG_FILE),
            title: format!("fuse {} {what}", &id[..id.len().min(12)]),
            scope: req
                .container
                .is_for_caller()
                .then(|| format!("velarx-image-{id}")),
            debug: tracing::enabled!(tracing::Level::DEBUG) && req.verity.enforced(),
            failure: serve_failed(&req.image.id, &purpose_name(req.purpose)),
        };
        Ok(Lowers {
            lowers: (0..m.layers.len())
                .rev()
                .map(|i| lower(velarx_fuse::erofs_tree::layer_dir(i)))
                .collect(),
            datas,
            verity: overlay.verity,
            stubs,
            measured: None,
            server: Some(Server::Waiting(Box::new(job))),
            lease: None,
        })
    }

    /// What the server asks for the files of an image that is being
    /// pulled with: the staging area, the socket of the engine that holds
    /// the pull and the token of each staged layer, and the descriptors of
    /// the indexes of the layers and of the directory of the startup
    /// profile, which the server holds for as long as the container runs.
    fn lazy_spec(
        &self,
        server: &FsServer,
        m: &Layout,
    ) -> Result<(velarx_composefs::serve::LazySpec, LazyFds), ServeFailure> {
        let staging = m
            .staging
            .clone()
            .ok_or("an image that is being pulled has no staging area")?;
        let config = &server.config;
        // (opened as names that are no link, as the images are)
        let indexes = m
            .layers
            .iter()
            .map(|l| cfs::open_layer_image(&l.index))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|e| ServeFailure::of_io_in("the index of a layer", e))?;
        let profile = match config.pull.lazy_profile_secs {
            0 => None,
            _ => m
                .profile
                .parent()
                .zip(m.profile.file_name().and_then(|n| n.to_str()))
                .map(|(dir, name)| {
                    Ok::<_, ServeFailure>((
                        open_dir(dir).map_err(ServeFailure::of_io)?,
                        name.to_string(),
                    ))
                })
                .transpose()?,
        };
        // (a layer that is complete has no staging: its files are in the
        // store)
        let staged = self.staging();
        let tokens = m
            .layers
            .iter()
            .filter_map(|l| {
                let token = staged.layer_token(&LayerKey::parse(&l.layer)?).ok()?;
                Some((l.layer.clone(), token))
            })
            .collect();
        let spec = velarx_composefs::serve::LazySpec {
            image_id: m.image_id.clone(),
            staging,
            pull: config.pull.clone(),
            fsverity: (config.storage.fsverity, config.storage.fsverity_require),
            proxy: velarx_content::imagefetch::socket(&config.services_dir()),
            tokens,
            profile: profile.as_ref().map(|(_, name)| name.clone()),
        };
        let fds = LazyFds {
            indexes: indexes.into_iter().map(Into::into).collect(),
            profile_dir: profile.map(|(dir, _)| dir),
        };
        Ok((spec, fds))
    }
}

#[cfg(test)]
mod tests {

    use crate::storage_driver::composefs::plan::{Enforced, LayerFiles};
    use crate::storage_driver::composefs::tests::util::{a_layer, driver};
    use crate::storage_driver::{DriverErrorKind, Purpose, Remedy, Unaccepted};
    use std::path::PathBuf;
    use velarx_db::{LayerKey, LayerRecord};
    use velarx_storage::VerityMode;
    use velarx_types::digest::Algorithm;

    /// An image that does not fit the digests of an enforced start is refused
    /// where it is measured, with the layer said and the digest it has (none:
    /// it has no digest, or is not there), for the chain of trust.
    #[tokio::test]
    async fn a_layer_image_that_is_not_the_one_named_says_its_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let d = driver(tmp.path()).await;
        let key = LayerKey::Whole(format!("sha256:{}", "ab".repeat(32)).parse().unwrap());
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
        let image = tmp.path().join("layer.erofs");
        let layer = LayerFiles {
            layer: key.to_string(),
            image: image.clone(),
            index: PathBuf::new(),
        };
        let accepted = ["sha256:aa".to_string()];
        let enforced = || {
            Some(Enforced {
                accepted: &accepted,
                purpose: Purpose::Root,
                layer: 1,
            })
        };
        // not there: Missing, and the layer is said with no digest found
        let e = d
            .measured_image("1234", 100, &layer, &record, enforced())
            .unwrap_err();
        assert!(matches!(e.kind, DriverErrorKind::Missing { .. }), "{e:?}");
        assert_eq!(e.remedy(), Some(Remedy::Repair));
        let unaccepted = Unaccepted {
            purpose: Purpose::Root,
            layer: 1,
            found: None,
        };
        assert_eq!(e.unaccepted.as_deref(), Some(&unaccepted));
        // a file the file system cannot measure, where the digests are
        // enforced: Corrupt
        std::fs::write(&image, b"image").unwrap();
        let e = d
            .measured_image("1234", 100, &layer, &record, enforced())
            .unwrap_err();
        assert!(matches!(e.kind, DriverErrorKind::Corrupt { .. }), "{e:?}");
        assert!(
            e.to_string().contains("cannot be measured")
                && e.to_string().contains("digests are enforced"),
            "{e}"
        );
        assert_eq!(e.unaccepted.as_deref(), Some(&unaccepted));
        // not enforced: no layer is said
        std::fs::remove_file(&image).unwrap();
        let e = d
            .measured_image("1234", 100, &layer, &record, None)
            .unwrap_err();
        assert_eq!(e.unaccepted, None);
    }

    /// An image the digests of which are enforced, replaced by a copy without
    /// fs-verity (what a writer of the store can do), is refused where it is
    /// measured, naming the image and that the digests are enforced.
    #[tokio::test]
    async fn an_enforced_image_without_fs_verity_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let d = driver(tmp.path()).await;
        let (_, record, layer) = a_layer(&d, "not what the manifest says");
        let digest = format!("sha256:{}", "ab".repeat(32));
        let accepted = [digest];
        let enforced = Some(Enforced {
            accepted: &accepted,
            purpose: Purpose::Root,
            layer: 1,
        });
        let e = d
            .measured_image("1234", 100, &layer, &record, enforced)
            .unwrap_err();
        let said = e.to_string();
        assert!(
            said.contains(&layer.image.display().to_string())
                && said.contains("digests are enforced"),
            "{said}"
        );
    }

    /// Where the store requires fs-verity, an image without it is refused
    /// with no enforced digest too: the overlay requires the digests of the
    /// files it names, and nobody measured it.  A store that does not
    /// require it takes the image unmeasured.
    #[tokio::test]
    async fn an_image_without_fs_verity_is_refused_where_the_store_requires_it() {
        let tmp = tempfile::tempdir().unwrap();
        let mut d = driver(tmp.path()).await;
        let (_, record, layer) = a_layer(&d, "an image with no fs-verity");
        let (_, unmeasured) = d
            .measured_image("1234", 100, &layer, &record, None)
            .unwrap();
        assert_eq!(unmeasured, None);
        d.fsverity = VerityMode::Require;
        let e = d
            .measured_image("1234", 100, &layer, &record, None)
            .unwrap_err();
        assert!(matches!(e.kind, DriverErrorKind::Corrupt { .. }), "{e:?}");
        assert!(e.to_string().contains("cannot be measured"), "{e}");
    }

    /// A layer that measures differently from every digest the engine gave is
    /// refused, enforced or not, whatever its record says.  Under
    /// `VELARX_VERITY_DIR` (a file system with fs-verity).
    #[tokio::test]
    async fn an_image_that_measures_differently_is_refused() {
        let Some(dir) = std::env::var_os("VELARX_VERITY_DIR") else {
            return eprintln!("VELARX_VERITY_DIR not set: skipped");
        };
        let tmp = tempfile::tempdir_in(dir).unwrap();
        let d = driver(tmp.path()).await;
        let (_, mut record, layer) = a_layer(&d, "an image");
        velarx_storage::VerityMode::On
            .manager()
            .unwrap()
            .enable(&layer.image)
            .unwrap();
        let real = velarx_storage::composefs_digest_of(Algorithm::Sha256, b"an image");
        let other = format!("sha256:{}", "ab".repeat(32));
        // not enforced: the digest the record has
        record.erofs = Some(other.clone());
        let e = d
            .measured_image("1234", 100, &layer, &record, None)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("has the fs-verity digest") && e.contains("expected"),
            "{e}"
        );
        // enforced: the lists of the manifest, whatever the record says
        record.erofs = Some(real.clone());
        let accepted = [other];
        let e = d
            .measured_image(
                "1234",
                100,
                &layer,
                &record,
                Some(Enforced {
                    accepted: &accepted,
                    purpose: Purpose::Root,
                    layer: 1,
                }),
            )
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("has the fs-verity digest") && e.contains("expected"),
            "{e}"
        );
        // and the image the record names is taken
        record.erofs = Some(real.clone());
        let (_, digest) = d
            .measured_image("1234", 100, &layer, &record, None)
            .unwrap();
        assert_eq!(digest, Some(real));
    }
}
