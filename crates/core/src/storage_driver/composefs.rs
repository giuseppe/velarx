// SPDX-License-Identifier: Apache-2.0
//! The `composefs` storage driver: the one there is, and the default.
//!
//! It holds the EROFS images of the layers of the store (`fuse::layer_erofs`):
//! made from the table of contents of each layer when it is pulled (a lazy
//! layer too: the image needs no content, only the digests of the files),
//! written next to the objects of the store with fs-verity where the file
//! system has it, and recorded with the layer (its fs-verity digest and the
//! owners of its files).  They are the store's, as the objects are: a
//! container is made of the images of the layers of its image, which are
//! checked and never made again behind the user's back; `system check
//! --repair` makes them again from the tables of contents.
//!
//! The merged EROFS of composefs-rs (`fuse::canonical`) is made only for its
//! digest, which the manifest of a sealed image states: at the pull of such
//! an image (checked), at a commit or a push (stated); it is not kept.
//!
//! This is the code that was the free functions of `ImageService`
//! (`services/image/composefs.rs`), behind [`LayerStore`] and
//! [`ContainerRoots`] and unchanged in what it does.  The container side is
//! in `container`.

use super::{
    objects, Capabilities, Collected, ContainerRoots, DriverError, DriverErrorKind, DriverResult,
    FilesChecked, IdmapWay, Keep, LayerArtifact, LayerRef, LayerStore, Leftover, Leftovers, Lower,
    Lowers, MountCaps, MountRequest, Mountable, MountsRequest, NewLayer, Planned, Prefs, Problem,
    ProblemKind, Purpose, Remedy, Root, Roots, StagedCommit, StagedLayer, StagedVerified, Swept,
    Synced, Unaccepted, Unenabled, UnusedLayers, Usage, VerityAsk, VerityEnforcement, Writable,
    WritableOptions, WritablePaths,
};
use crate::services::image::seal;
use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info};
use velarx_config::ComposefsDigests;
use velarx_content::pull::staged::Staging;
use velarx_db::{Database, ImageRecord, LayerKey, LayerRecord};
use velarx_fuse::composefs::{self as cfs};
use velarx_fuse::erofs_tree::Stubs;
use velarx_graph::images::{write_layer_images_in, Durable};
use velarx_graph::objects::{open_dir, problem, sweep};
use velarx_storage::{FileStore, Toc, VerityMode};
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::{ImageError, OciManifest};

mod container;
mod pool;
mod staged;

/// The name of the driver.
pub const NAME: &str = "composefs";

static CAPABILITIES: Capabilities = Capabilities {
    lazy: true,
    serve_content: true,
    rootless: true,
    // the kernel's overlay checks them on mounts of root, the FUSE file
    // system on open
    verity: Prefs::new(&[VerityEnforcement::Kernel, VerityEnforcement::OnOpen]),
    max_layers: Some(cfs::OVERLAY_MAX_STACK),
    // (no quota of the layer: `size_limit` is refused)
    writable_size_limit: false,
    root: MountCaps {
        idmap: Prefs::new(&[IdmapWay::DriverMount, IdmapWay::Translate]),
    },
    // (an image mounted in a container is made of the layers at each start,
    // as the root is, with the same ways of mapping the owners)
    volume: Some(MountCaps {
        idmap: Prefs::new(&[IdmapWay::DriverMount, IdmapWay::Translate]),
    }),
    tenants: 1,
};

/// What the configuration says of the driver (`[storage] composefs` and
/// `composefs_digests`, the `options` of its `[[store]]`).
#[derive(Debug, Clone)]
pub struct ComposefsOptions {
    /// Whether the root file systems of containers are composefs images; else
    /// the image server serves them, and why.
    pub enabled: Result<(), String>,
    /// Whether the kernel mounts them (this process is root, and the kernel
    /// mounts an EROFS image from a file: `file_backed_erofs`); else the
    /// image server serves them.
    pub kernel_mount: Result<(), String>,
    /// Whether the mounts of the same image share one superblock
    /// (`shared_superblock`): the kernel mounts get the option
    /// `superblock_share`.
    pub superblock_share: bool,
    /// What the manifests must say of the EROFS images of their layers.
    pub digests: ComposefsDigests,
    /// The regular files of 1 to this many bytes that a layer made here
    /// holds in its EROFS image instead of as objects of the store: 0 none,
    /// -1 every file (the option `inline_threshold`).
    pub inline_threshold: i64,
    /// The image server that serves the layers the kernel does not mount
    /// (`velarx-monitor --image-server`).
    pub server: ImageServer,
}

/// Where the image server is and what it needs of the host.
#[derive(Debug, Clone)]
pub struct ImageServer {
    /// The monitor binary, which is the server with `--image-server`.
    pub program: PathBuf,
    /// The run root, where the kernel's answers are kept for the boot.
    pub run_root: PathBuf,
    /// The configuration of the engine: how the server fetches the files of an
    /// image that is being pulled (`[pull]`, the fetchers, `fsverity`).
    pub config: Arc<velarx_config::Config>,
}

/// The descriptors the image server of an image that is being pulled is
/// passed after the directories of the objects.
#[derive(Default)]
struct LazyFds {
    /// The index of each layer, the lowest first.
    indexes: Vec<std::os::fd::OwnedFd>,
    /// The directory of the startup profile.
    profile_dir: Option<std::os::fd::OwnedFd>,
}

impl ImageServer {
    pub fn new(program: PathBuf, run_root: PathBuf, config: Arc<velarx_config::Config>) -> Self {
        Self {
            program,
            run_root,
            config,
        }
    }
}

impl ComposefsOptions {
    /// Options that use nothing of the host yet (`[storage] composefs` not
    /// read): the image server serves every root file system.
    pub fn new(server: ImageServer) -> Self {
        Self {
            enabled: Err("not configured".into()),
            kernel_mount: Err("not configured".into()),
            superblock_share: false,
            digests: ComposefsDigests::default(),
            inline_threshold: 0,
            server,
        }
    }

    /// The options of `[storage] composefs = mode` ("auto" or "off"), with
    /// what the host allows; says in the log what the root file systems of
    /// containers will be.  `root` is the directory of the store: whether the
    /// kernel mounts an EROFS image from a file depends on the file system
    /// the images are on (`file_backed_erofs`).
    pub fn for_mode(mode: &str, server: ImageServer, root: &Path) -> Self {
        let enabled = availability(mode);
        let native = enabled
            .clone()
            .and_then(|()| native_availability(&server.run_root, &cfs::pool_dir(root)));
        let superblock_share = native.clone().unwrap_or_default();
        let kernel_mount = native.map(drop);
        match (&enabled, &kernel_mount) {
            (Ok(()), Ok(())) => {
                info!("composefs: root file systems from the EROFS images of the layers")
            }
            (Ok(()), Err(why)) => {
                info!("composefs: images of the layers served by the image server ({why})")
            }
            (Err(why), _) => {
                info!(
                    "composefs: not used ({why}): root file systems are served by the image server"
                )
            }
        }
        Self {
            enabled,
            kernel_mount,
            superblock_share,
            ..Self::new(server)
        }
    }
}

/// Whether the kernel may mount the images (`[storage] composefs`): else
/// why not, and the image server serves them.
fn availability(mode: &str) -> Result<(), String> {
    match mode {
        "off" => Err("[storage] composefs is off".into()),
        "auto" => Ok(()),
        other => Err(format!("[storage] composefs is {other:?}, not auto or off")),
    }
}

/// The feature of the run root that says whether the kernel mounts an EROFS
/// image from a file (`velarx_base::features`).
const FILE_BACKED_EROFS: &str = "erofs-file";

/// The feature of the run root that says whether two mounts of the same EROFS
/// image with the option `superblock_share` are one superblock.  It is looked
/// for only where the kernel mounts from a file at all.
const SUPERBLOCK_SHARE: &str = "erofs-superblock-share";

/// Whether the kernel mounts them: this process is root of the initial user
/// namespace (an unprivileged user cannot mount EROFS images, or an overlay
/// with data-only layers), knows EROFS, and mounts an image from a regular
/// file without a block device (`file_backed_erofs`).  The answer says whether
/// the mounts of one image share their superblock (`shared_superblock`).
fn native_availability(run_root: &Path, images: &Path) -> Result<bool, String> {
    if !velarx_base::ids::rootful().map_err(|e| e.to_string())? {
        return Err("not root of the initial user namespace".into());
    }
    // the kernel must know EROFS (the module loads on the first use)
    rustix::mount::fsopen("erofs", rustix::mount::FsOpenFlags::FSOPEN_CLOEXEC)
        .map_err(|e| format!("the kernel cannot mount EROFS: {e}"))?;
    // (an answer is about the file system of the images, in this boot)
    let key = format!(
        "{} {}",
        velarx_nsid::store::boot_id().unwrap_or_default(),
        images.display()
    );
    file_backed(run_root, &key, || file_backed_erofs(images))?;
    shared_superblock(run_root, &key, || shares_superblock(images))
}

/// The answer of the feature `erofs-file` of the run root (`probe` finds it
/// the first time in a boot, for the images `key` names): the reason the
/// kernel does not mount from a file, or why it could not be found out.
fn file_backed(
    run_root: &Path,
    key: &str,
    probe: impl FnOnce() -> std::io::Result<Option<bool>>,
) -> Result<(), String> {
    match velarx_base::features::cached(run_root, FILE_BACKED_EROFS, key, probe) {
        Ok(Some(false)) => Err(
            "the kernel cannot mount an EROFS image from a file (file-backed EROFS: Linux 6.12 or later) on the file system of the images".into(),
        ),
        Ok(_) => Ok(()),
        Err(e) => Err(format!(
            "cannot find out whether the kernel mounts an EROFS image from a file: {e}"
        )),
    }
}

/// The answer of the feature `erofs-superblock-share` of the run root (asked
/// where the kernel mounts from a file): whether the option is known and the
/// mounts of one image are one superblock.  No is not an error, each mount has
/// its own; an answer that cannot be found out is.
fn shared_superblock(
    run_root: &Path,
    key: &str,
    probe: impl FnOnce() -> std::io::Result<Option<bool>>,
) -> Result<bool, String> {
    match velarx_base::features::cached(run_root, SUPERBLOCK_SHARE, key, probe) {
        Ok(answer) => Ok(answer == Some(true)),
        Err(e) => Err(format!(
            "cannot find out whether the kernel shares the superblock of EROFS mounts: {e}"
        )),
    }
}

/// The name of the image of the probe, in the directory of the images: a
/// temporary file of that directory (`stray_images`), so that one a crash
/// left is a leftover that the collection removes.
const PROBE_PREFIX: &str = ".tmp-probe-";

/// `probe` run on an empty image written in `images`, the directory of the
/// store's images, where the real ones are, opened as they are
/// (`open_layer_image`, which takes the lock).  The image is removed when it
/// returns.
fn on_probe_image<T>(
    images: &Path,
    probe: impl FnOnce(&Path, std::fs::File) -> std::io::Result<T>,
) -> std::io::Result<T> {
    use std::io::Write;
    let dir = cfs::images_dir(images);
    std::fs::create_dir_all(&dir)?;
    let image = velarx_fuse::layer_erofs::layer_image(&[]).map_err(std::io::Error::other)?;
    let mut file = tempfile::Builder::new()
        .prefix(PROBE_PREFIX)
        .suffix(".erofs")
        .tempfile_in(&dir)?;
    file.write_all(&image.image)?;
    file.flush()?;
    let opened = cfs::open_layer_image(file.path())?;
    probe(file.path(), opened)
}

/// Whether the kernel mounts an EROFS image from a regular file (Linux 6.12
/// and later, on a file system that can be read through the page cache): the
/// empty image is mounted detached.  An answer
/// of the kernel is `Some`; a failure that says nothing of the kernel (no
/// memory, no descriptor, a directory that cannot be written) is an error,
/// and nothing is kept.
fn file_backed_erofs(images: &Path) -> std::io::Result<Option<bool>> {
    on_probe_image(images, |_, probe| {
        file_backed_answer(velarx_runtime::imagemount::mount_erofs(&probe, false).map(drop))
    })
}

/// What the mount of the image of the probe says: yes where it is mounted,
/// no where the kernel refuses a file as the source of an EROFS (a file
/// system it cannot read the image through), an error for a failure that
/// says nothing of the kernel.
fn file_backed_answer(mounted: std::io::Result<()>) -> std::io::Result<Option<bool>> {
    match mounted {
        Ok(()) => Ok(Some(true)),
        Err(e) if velarx_runtime::imagemount::refuses_a_file(&e) => {
            debug!("composefs: the kernel does not mount an EROFS image from a file: {e}");
            Ok(Some(false))
        }
        Err(e) => Err(e),
    }
}

/// Whether the kernel shares the superblock of two mounts of an image with
/// `superblock_share`: the empty image is mounted twice, detached, and the
/// roots of the mounts are one device.
///
/// (The probe of `erofs-file` mounts without the option: it asks what the
/// kernel does with a file, before the option is looked for.)
fn shares_superblock(images: &Path) -> std::io::Result<Option<bool>> {
    on_probe_image(images, |_, probe| {
        use velarx_runtime::imagemount::mount_erofs;
        let first = mount_erofs(&probe, true);
        let second = mount_erofs(&probe, true);
        shared_answer(first.and_then(|first| {
            let second = second?;
            Ok(rustix::fs::fstat(first)?.st_dev == rustix::fs::fstat(second)?.st_dev)
        }))
    })
}

/// What the mounts of the image of the probe say: yes where both are mounted
/// and are one device, no where they are two or the kernel refuses the option
/// (`EINVAL`, an unknown parameter), an error for a failure that says nothing
/// of the kernel.
fn shared_answer(mounted: std::io::Result<bool>) -> std::io::Result<Option<bool>> {
    match mounted {
        Ok(shared) => Ok(Some(shared)),
        Err(e) if velarx_runtime::imagemount::refuses_a_file(&e) => {
            debug!("composefs: the kernel does not share the superblock of EROFS mounts: {e}");
            Ok(Some(false))
        }
        Err(e) => Err(e),
    }
}

/// Make the images of the layers `(key, TOC)`, in memory.
fn build_layer_images(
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
fn link_put(dir: BorrowedFd<'_>, store: &velarx_storage::FileStore) -> std::io::Result<()> {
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
fn write_layer_images(
    built: &[NewLayer],
    store: &velarx_storage::FileStore,
) -> std::io::Result<HashMap<LayerKey, LayerArtifact>> {
    write_layer_images_in(built, store.root(), Durable::new(store))
}

/// Make and write the images of the layers `(key, TOC)` in the store.
fn make_layer_images(
    layers: &[(LayerKey, &velarx_storage::Toc)],
    store: &velarx_storage::FileStore,
) -> std::io::Result<HashMap<LayerKey, LayerArtifact>> {
    write_layer_images(&build_layer_images(layers)?, store)
}

/// What is wrong with the image of a layer at `path`, recorded with the
/// fs-verity digest `recorded`; `full` reads it, and compares it with the
/// image its table of contents makes.  A layer whose image holds files
/// itself (`held`: its threshold and where each file is) has no image its
/// table alone makes: `full` reads it in pieces, never whole in memory, and
/// hashes each file it holds against the digest the table gives.
fn layer_problems(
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
    // opens the images it mounts)
    let mut file = match cfs::open_checked_layer_image(path, &[recorded.to_string()], false) {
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
            path, &file, alg, recorded, threshold, toc, extents,
        ));
        return found;
    }
    let mut bytes = Vec::new();
    if let Err(e) = std::io::Read::read_to_end(&mut file, &mut bytes) {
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

/// The files of a layer image, as `layer_images` finds them: the image and its
/// index.
type ImageFiles = (PathBuf, PathBuf);

/// The images of the layers whose files are missing or not the ones
/// recorded, with the remedy.
fn missing_image(image_id: &str, layer: &LayerKey, why: impl std::fmt::Display) -> DriverError {
    let image = match image_id {
        "" => String::new(),
        id => format!("image {id}: "),
    };
    DriverError::missing(
        NAME,
        Some(layer),
        format!("{image}the EROFS image of the layer {layer} {why}"),
        Remedy::Repair,
    )
}

fn storage_error(e: std::io::Error) -> DriverError {
    DriverError::storage(
        NAME,
        format!("cannot make the EROFS images of the layers: {e}"),
    )
}

fn join_error(e: tokio::task::JoinError) -> DriverError {
    DriverError::storage(NAME, e.to_string())
}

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
struct Enforced<'a> {
    /// The fs-verity digests of the manifest for the layer: one of them.
    accepted: &'a [String],
    purpose: Purpose,
    /// The layer, from 1.
    layer: usize,
}

/// What a container's mount is made of: the images of the layers of its
/// image, the objects and the owners.
struct Layout {
    /// The images of its layers, the lowest first.
    layers: Vec<LayerFiles>,
    /// The id of the image.
    image_id: String,
    /// The startup profile of the image (`profile_path`).
    profile: PathBuf,
    /// The owners of the files of the layers (uids, gids), which the mapping
    /// of a user namespace must cover.
    owners: (Vec<u32>, Vec<u32>),
    /// Every file of the image is in the store.
    complete: bool,
    /// The objects of the store: the data-only layer.
    objects: PathBuf,
    /// The objects of the read-only image stores: data-only layers under it,
    /// in their order.
    more_objects: Vec<PathBuf>,
    /// The staging directory of the store (`staging`) when the image is one
    /// that is being pulled: the staging directories of its layers
    /// (`layers/<stem>/files`) are its data-only layers after the objects.
    staging: Option<PathBuf>,
    /// The `verity` option of the overlay as root: off, on or require.
    verity: String,
}

/// The EROFS image of a layer and its index.
struct LayerFiles {
    /// The key of the layer, for the fetches of the files it lacks.
    layer: String,
    image: PathBuf,
    index: PathBuf,
}

/// What the driver makes of a request for a mount (`mount_plan`).
struct Prepared {
    /// What the mount is made of.
    m: Layout,
    /// The driver mounts it with the kernel: this process is root, the files
    /// of the image are all in the store, the kernel mounts an EROFS image
    /// from a file, the mapping of a user namespace covers its owners.  Else
    /// the image server serves the layers.
    kernel: bool,
    /// The layers are mounted with the mapping of the container's user
    /// namespace (idmapped mounts): it maps every owner of the image.
    idmapped: bool,
}

/// The driver of the store: the objects, the images of the layers, the files
/// of the staging area.
pub struct ComposefsDriver {
    db: Database,
    store: Arc<FileStore>,
    staging_dir: PathBuf,
    /// What fs-verity stored files get
    fsverity: VerityMode,
    options: ComposefsOptions,
    /// [`Self::store_has_verity`]
    store_verity: std::sync::OnceLock<bool>,
}

/// The files the EROFS images of the layers of the store hold themselves
/// (`layers.inline`): where each is, found by its digest.
/// The `verity=` of the overlay: what the store requires, else what its file
/// system has (`store`), never what an image of a layer happens to have.  The
/// overlay checks the fs-verity digests of the files where the store has
/// fs-verity, as the images of its layers and its objects then have it (on a
/// file system without it, every digest would be one that the file lacks).
fn overlay_verity(mode: VerityMode, enforce: bool, store: impl FnOnce() -> bool) -> &'static str {
    match mode {
        _ if enforce => "require",
        VerityMode::Require => "require",
        VerityMode::Off => "off",
        VerityMode::On if store() => "on",
        VerityMode::On => "off",
    }
}

/// Why the image server's mount could not be made: the words, and whether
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

/// The mount of an image needs more open files than the process may have
/// ([`velarx_base::hardening::open_files_needed`]: descriptors for each of its
/// layers, two while the kernel mounts them, three for the image server of a
/// lazy image), which only a higher hard limit mends.  There is no other way
/// to mount the image.
fn no_open_files(image: &str, needed: u64) -> DriverError {
    let (soft, hard) = velarx_base::hardening::open_files();
    DriverError::storage(
        NAME,
        format!(
            "image {image}: mounting {}: raise the hard limit of open files (`ulimit -Hn`, `LimitNOFILE=` of the unit)",
            velarx_base::hardening::NoOpenFiles { needed, soft, hard }
        ),
    )
}

impl ComposefsDriver {
    /// What the driver can do, whatever its options.
    pub fn capabilities_of() -> &'static Capabilities {
        &CAPABILITIES
    }

    /// The driver of `store` (and the staging area `staging_dir` of its pulls)
    /// as `options` say.
    pub fn new(
        db: Database,
        store: Arc<FileStore>,
        staging_dir: PathBuf,
        fsverity: VerityMode,
        options: ComposefsOptions,
    ) -> Self {
        Self {
            db,
            store,
            staging_dir,
            fsverity,
            options,
            store_verity: std::sync::OnceLock::new(),
        }
    }

    fn staging(&self) -> Staging {
        Staging::new(&self.staging_dir)
    }

    /// Whether the file system of the store has fs-verity (probed once).
    fn store_has_verity(&self) -> bool {
        *self
            .store_verity
            .get_or_init(|| velarx_storage::probe(self.store.root()).is_ok())
    }

    /// Where the files are that the images of the layers hold.
    /// The objects of this store and of the read-only image stores there are.
    fn objects_dirs(&self) -> Vec<PathBuf> {
        objects::objects_dirs(&self.store)
    }

    /// The objects of this store and of every read-only one, whether they
    /// exist or not ([`objects::stores`]): where the images of the layers
    /// are.
    fn stores(&self) -> Vec<PathBuf> {
        objects::stores(&self.store)
    }

    /// The store and the additional image stores, as the messages name them.
    fn store_names(&self) -> String {
        self.stores()
            .iter()
            .map(|o| cfs::root_of(o).display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The images of the layers of `image_id` (the image, its index), from
    /// the store that has each: an error when one is missing.
    fn layer_images(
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
    fn mount_plan(&self, req: &MountRequest<'_>, at_start: bool) -> DriverResult<Prepared> {
        let MountRequest {
            image,
            layers,
            mapping,
            verity,
            ..
        } = req;
        let (image, layers, mapping, enforce) = (*image, *layers, *mapping, verity.enforced());
        let files = self.layer_images(&image.id, layers)?;
        let has_verity = files
            .first()
            .is_some_and(|(image, _)| velarx_fuse::view::layer_image_has_verity(image));
        let first_image = files.first().map(|(image, _)| image.clone());
        let enforce = enforce || self.options.digests == ComposefsDigests::Require;
        let verity = overlay_verity(self.fsverity, enforce, || self.store_has_verity()).to_string();
        let complete = !image.is_lazy;
        // (the kernel cannot check the files an image lacks, and nothing
        // else would: the files of a lazy image come as the container reads
        // them.  The engine refuses it first, with the reason it enforces
        // (the node's `require` or `--security-opt verity=enforce`), at the
        // create and at the start; this is the driver's own word at a start,
        // for a caller that did not)
        if at_start && enforce && !complete {
            return Err(DriverError::of(
                NAME,
                DriverErrorKind::DigestEnforced,
                format!(
                    "image {}: the digests are enforced and the image is not all in the store (a lazy pull): the overlay cannot check the files it lacks; let it be fetched whole first",
                    image.id
                ),
            ));
        }
        if !complete {
            // (the profile a container of the image records is saved next to
            // the records of the store: the directory is there before the
            // first layer is committed)
            if let Some(dir) = cfs::profile_path(self.store.root(), &image.id).parent() {
                std::fs::create_dir_all(dir).map_err(|e| DriverError::io(NAME, e))?;
            }
        }
        let objects = self.objects_dirs();
        // (the data-only layers: the objects of the stores, and the files
        // fetched for each layer of a lazy image; the pull refused more)
        let limit = Self::capabilities_of()
            .max_image_layers(objects.len(), !complete)
            .unwrap_or(usize::MAX);
        if layers.len() > limit {
            return Err(DriverError::storage(
                NAME,
                format!(
                    "image {}: its {} layers are more than the {limit} the overlay of a container takes with the data-only layers of the {} stores{}",
                    image.id,
                    layers.len(),
                    objects.len(),
                    if complete { "" } else { " and of the files fetched for each layer of an image that is not all in the store" },
                ),
            ));
        }
        let native_ok = self.options.enabled.is_ok() && self.options.kernel_mount.is_ok();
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
            owners: image_owners(layers),
            complete,
            objects: objects[0].clone(),
            more_objects: objects[1..].to_vec(),
            staging: (!complete).then(|| self.staging_dir.clone()),
            verity,
        };
        let mut prepared = Prepared {
            m,
            kernel: native_ok && complete,
            idmapped: false,
        };
        // The owners of the files must be shown: the mapping of the container's
        // user namespace, or else the ids the engine has, covers every owner
        // of the image or the image does not start (squashed owners are shown
        // as the root of the container).  The driver says so itself, at the
        // create of the container and at each start, whoever would mount it.
        if let Some(why) = req
            .mapping
            .or(req.translate)
            .and_then(|t| t.unmapped_owners_error(&prepared.m.owners))
        {
            return Err(DriverError::storage(NAME, why));
        }
        // a container with a user namespace: its mapping on idmapped
        // mounts of the layers, which map every owner of the image
        // (FUSE translates those, and squashes what is not mapped)
        if let (Some(t), true) = (mapping, prepared.kernel) {
            if t.squash {
                debug!(
                    "Image {}: FUSE root file system: unmapped owners are squashed",
                    image.id
                );
                prepared.kernel = false;
            } else {
                prepared.idmapped = true;
            }
        }
        // Enforced digests need a store with fs-verity.  A start measures
        // every image strictly (`mount`) and says what is wrong with an image
        // that has none, when the file system takes fs-verity.  The create is
        // refused here, with the store named.
        if enforce && !has_verity && !(at_start && !Self::unmeasurable(first_image.as_deref())) {
            return Err(DriverError::of(
                NAME,
                DriverErrorKind::DigestEnforced,
                no_verity_refusal(first_image.as_deref(), self.store.root()),
            ));
        }
        Ok(prepared)
    }

    /// Whether the file system of the first image takes no
    /// fs-verity (or has blocks under 4096 bytes), whatever the image: the
    /// store cannot enforce digests.  False for an image that has none on a
    /// file system that does, or cannot be opened (the measure says why).
    fn unmeasurable(first: Option<&Path>) -> bool {
        first.is_some_and(|image| {
            cfs::open_layer_image(image).is_ok_and(|f| {
                matches!(
                    velarx_storage::measure_file(&f),
                    Err(velarx_storage::FsVerityError::NotSupported)
                ) || !rustix::fs::fstatfs(&f).is_ok_and(|s| s.f_bsize >= 4096)
            })
        })
    }

    /// How the root file system of a container of the image of the request,
    /// or an image mounted in it, is made, with no mount made.
    fn plan(&self, req: &MountRequest<'_>) -> DriverResult<Planned> {
        self.mount_plan(req, false)?;
        Ok(Planned::overlay(req.mapping.is_some(), req.label.is_some()))
    }

    /// The layers of the request at this start, for the engine to make the
    /// overlay of: the detached mounts of the EROFS images of the layers
    /// (idmapped for a container with a user namespace) and of the directories
    /// of the objects, or the FUSE file system of the image server.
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
    /// after these checks is not tried again: the image server serves the
    /// layers (a root engine's fallback), and a server that cannot start or
    /// answer is an error with its reason.
    fn mount(&self, req: &MountRequest<'_>) -> DriverResult<Root> {
        let prepared = self.mount_plan(req, true)?;
        let lists = match req.verity {
            // (the engine enforces the digests where the store says so: a
            // start that does not would mount images measured against
            // nothing of the manifest)
            VerityAsk::Off if self.options.digests == ComposefsDigests::Require => {
                return Err(DriverError::of(
                    NAME,
                    DriverErrorKind::DigestEnforced,
                    format!(
                        "image {}: [storage] composefs_digests is \"require\" and the start gave no digests of the manifest to measure its layers against",
                        req.image.id
                    ),
                ))
            }
            VerityAsk::Off => None,
            VerityAsk::Enforce { accepted } if accepted.len() == req.layers.len() => {
                Some(accepted)
            }
            VerityAsk::Enforce { accepted } => {
                return Err(DriverError::storage(
                    NAME,
                    format!(
                        "image {}: {} lists of digests for its {} layers",
                        req.image.id,
                        accepted.len(),
                        req.layers.len()
                    ),
                ))
            }
        };
        // (the descriptors of the layers: the limit is raised before the first
        // is opened, or the mount is refused with nothing opened)
        let needed = velarx_base::hardening::open_files_needed(req.layers.len());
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
        let what = match req.purpose {
            Purpose::Root => "root file system".to_string(),
            Purpose::Volume { index } => format!("image mount {index}"),
        };
        let mapped = req.mapping.is_some();
        let kernel = match prepared.kernel {
            true => match self.kernel_lowers(req, &prepared, &images) {
                Ok(lowers) => Some(lowers),
                // (the image server holds as many descriptors again: no
                // other way to mount it)
                Err(e) if velarx_runtime::imagemount::out_of_descriptors(&e) => {
                    return Err(no_open_files(&req.image.id, needed))
                }
                Err(e) => {
                    info!(
                        "Image {}: the kernel mount of the {what} failed, the image server serves it: {e}",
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
                        format!(
                            "image {}: the image server cannot serve the {what}: {}",
                            req.image.id, e.message
                        ),
                    )
                })?,
        };
        lowers.measured = lists.map(|_| digests.into_iter().rev().flatten().collect());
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
        let recorded;
        let (accepted, strict) = match &enforced {
            Some(e) => (e.accepted, true),
            None => {
                recorded = [record
                    .erofs
                    .clone()
                    .ok_or_else(|| missing_image(image_id, &record.key, "is not recorded"))?];
                (&recorded[..], self.fsverity == VerityMode::Require)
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
        let got = cfs::measure_layer_image(&file, &l.image, accepted, strict)
            .map_err(|e| refused(e, Some(&file)))?;
        Ok((file, got))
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
        let metas = images
            .iter()
            .map(|image| mount_erofs(image, self.options.superblock_share))
            .collect::<std::io::Result<Vec<_>>>()?;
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

    /// The layers served by the image server of `req`, started with the
    /// measured `images` (the top layer first), the directories of the
    /// objects and what the FUSE file system needs: a directory of its mount
    /// for each layer, the data-only layers and the server's pidfd.  The
    /// images are closed once the server has them (a descriptor is a scarce
    /// thing with hundreds of layers).
    fn served_lowers(
        &self,
        req: &MountRequest<'_>,
        p: &Prepared,
        images: Vec<std::fs::File>,
        mapped: bool,
    ) -> Result<Lowers, ServeFailure> {
        use std::os::fd::AsFd;
        use velarx_composefs::imageserver;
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
        let id = req.container.id();
        let request = imageserver::Request {
            name: format!(
                "{} {}",
                &id[..id.len().min(12)],
                match req.purpose {
                    Purpose::Root => "root".to_string(),
                    Purpose::Volume { index } => format!("mount {index}"),
                }
            ),
            layers: m.layers.iter().map(|l| l.layer.clone()).collect(),
            datas: data.len(),
            owners: m.owners.clone(),
            store: self.store.root().to_path_buf(),
            more_stores: self.store.additional().to_vec(),
            translate: translate.clone(),
            userxattr: velarx_base::ids::in_user_namespace().map_err(|e| e.to_string())?,
            verity: m.verity.clone(),
            enforce: req.verity.enforced(),
            run_root: server.run_root.clone(),
            lazy,
            debug: tracing::enabled!(tracing::Level::DEBUG),
        };
        // (the server takes the lowest layer first)
        let lowest_first: Vec<_> = images.iter().rev().map(|f| f.as_fd()).collect();
        let rest: Vec<_> = data
            .iter()
            .map(|d| d.as_fd())
            .chain(lazy_fds.indexes.iter().map(|f| f.as_fd()))
            .chain(lazy_fds.profile_dir.iter().map(|f| f.as_fd()))
            .collect();
        let log = req.container.bundle().join(imageserver::LOG_FILE);
        let served = imageserver::start(&server.program, &request, &lowest_first, &rest, &log)?;
        drop((lazy_fds, images));
        let mount = Arc::new(served.mount);
        let lower = |sub: String| Lower {
            mount: mount.clone(),
            sub,
            mapped,
        };
        let datas = match served.reply.through_fuse {
            true => vec![lower(velarx_fuse::erofs_tree::DATA_DIR.to_string())],
            // (the directories of the objects are of this namespace: the
            // overlay takes them as mounts of their own)
            false => data
                .iter()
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
        Ok(Lowers {
            lowers: (0..m.layers.len())
                .rev()
                .map(|i| lower(velarx_fuse::erofs_tree::layer_dir(i)))
                .collect(),
            datas,
            verity: served.reply.verity,
            stubs: match served.reply.lowest_stubs {
                true => Stubs::Lowest,
                false => Stubs::Every,
            },
            measured: None,
            server: Some(served.server),
            lease: None,
        })
    }

    /// What the image server asks for the files of an image that is being
    /// pulled with: the staging area, the socket of the engine that holds
    /// the pull and the token of each staged layer, and the descriptors of
    /// the indexes of the layers and of the directory of the startup
    /// profile, which the server holds for as long as the container runs.
    fn lazy_spec(
        &self,
        server: &ImageServer,
        m: &Layout,
    ) -> Result<(velarx_composefs::imageserver::LazySpec, LazyFds), ServeFailure> {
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
        let spec = velarx_composefs::imageserver::LazySpec {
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

    /// The images of the layers made from their tables of contents.
    async fn make_images(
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
}

#[async_trait]
impl LayerStore for ComposefsDriver {
    fn name(&self) -> &str {
        NAME
    }

    fn graph_name(&self) -> &str {
        "overlay"
    }

    fn capabilities(&self) -> &Capabilities {
        &CAPABILITIES
    }

    fn status(&self) -> DriverResult<Vec<(String, String)>> {
        let how = |r: &Result<(), String>| match r {
            Ok(()) => "yes".to_string(),
            Err(why) => format!("no ({why})"),
        };
        Ok(vec![
            ("composefs".into(), how(&self.options.enabled)),
            ("kernel mount".into(), how(&self.options.kernel_mount)),
            (
                "composefs digests".into(),
                format!("{:?}", self.options.digests).to_lowercase(),
            ),
        ])
    }

    fn put(&self, put: BorrowedFd<'_>, layers: &[NewLayer]) -> DriverResult<()> {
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

    fn sync(&self) -> DriverResult<Synced> {
        self.store
            .barrier(self.store.root())
            .map(|()| Synced::default())
            .map_err(storage_error)
    }

    fn holds_object(&self, key: &str, size: u64) -> DriverResult<bool> {
        Ok(self.store.holds(key, size))
    }

    async fn has_layers(&self, layers: &[LayerRef]) -> DriverResult<Vec<bool>> {
        objects::has_layers(NAME, &self.db, layers).await
    }

    async fn repair(&self, layers: &[LayerRef]) -> DriverResult<HashMap<LayerKey, LayerArtifact>> {
        let tocs = objects::tocs_of(NAME, &self.db, layers).await?;
        self.make_images(tocs).await
    }

    async fn remake_staged(&self, id: &str) -> DriverResult<()> {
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

    fn verify_staged(&self, layers: &[StagedLayer]) -> DriverResult<StagedVerified> {
        let staged = staged::Staged::of(&self.staging(), layers);
        staged::verify(&staged, &self.store, self.fsverity)
            .map_err(|e| DriverError::storage(NAME, e.to_string()))
    }

    fn commit_staged(
        &self,
        layers: &[StagedLayer],
        verified: StagedVerified,
        done: &[velarx_graph::LayerDone],
    ) -> DriverResult<StagedCommit> {
        let staged = staged::Staged::of(&self.staging(), layers);
        staged::commit(&staged, verified, &self.store, done)
            .map_err(|e| DriverError::storage(NAME, e.to_string()))
    }

    /// The object, else a temporary copy of the extent of the EROFS image
    /// that holds the file (`layers.inline`): what reads a file by its
    /// digest does not see the difference.
    fn open_object(&self, key: &str, size: u64) -> DriverResult<std::fs::File> {
        objects::open_object(NAME, &self.db, &self.store, &self.staging_dir, key, size)
    }

    fn open_file(&self, key: &str) -> DriverResult<velarx_storage::ChunkFile> {
        objects::find_content(NAME, &self.db, &self.store, key)?.range(NAME)
    }

    fn open_additional(&self, roots: &[PathBuf]) -> DriverResult<()> {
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

    fn holds(&self, keys: &[String]) -> DriverResult<Vec<bool>> {
        Ok(keys.iter().map(|k| self.store.contains(k)).collect())
    }

    fn profile(&self, image_id: &str) -> DriverResult<Option<std::fs::File>> {
        match std::fs::File::open(cfs::profile_path(self.store.root(), image_id)) {
            Ok(file) => Ok(Some(file)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DriverError::io(NAME, e)),
        }
    }

    fn remove_image(&self, image_id: &str) -> DriverResult<()> {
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

    fn image_files(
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

    async fn leftovers(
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

    fn check_files(
        &self,
        files: &[(String, u64)],
        full: bool,
        deadline: Option<std::time::Instant>,
    ) -> DriverResult<FilesChecked> {
        Ok(pool::check(
            &self.store,
            self.fsverity,
            files,
            full,
            deadline,
        ))
    }

    fn enable_verity(&self, keys: &[String]) -> DriverResult<Vec<Result<(), Unenabled>>> {
        pool::enable(&self.store, self.fsverity, keys)
    }

    fn staged_images(&self, layers: &[LayerKey]) -> DriverResult<Vec<bool>> {
        let stand_in = self.staging().objects_stand_in();
        Ok(layers
            .iter()
            .map(|l| cfs::layer_image_path(&stand_in, &l.file_stem()).is_file())
            .collect())
    }

    fn measure_layers(&self, layers: &[LayerRecord]) -> DriverResult<Vec<LayerKey>> {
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

    fn probe_verity(&self, alg: Algorithm, required: bool) -> Result<(), String> {
        velarx_storage::probe_algorithm(self.store.root(), alg, required)
    }

    fn mountable(&self, lazy: bool) -> DriverResult<Option<Mountable>> {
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

    async fn check(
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
        // the digests the manifest states for the layers, against the
        // images the records have (lazy or not: the image needs no file)
        let mut stated = Vec::new();
        if let Ok(m) = serde_json::from_str::<OciManifest>(&image.manifest) {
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
        let sealed = serde_json::from_str::<OciManifest>(&image.manifest)
            .ok()
            .and_then(|m| seal::expected(&m).ok())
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

    /// The layers whose image is locked: mounted by the kernel, which holds
    /// the lock, or served by an image server.
    fn lock_unused_layers(&self, layers: &[LayerKey]) -> DriverResult<UnusedLayers> {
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

    fn collect(&self, keep: &Keep) -> DriverResult<Collected> {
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

    fn remove_files(&self, keys: &[String]) -> DriverResult<Collected> {
        Ok(pool::remove(&self.store, keys))
    }

    fn sweep(&self, live: &HashSet<String>, dry_run: bool) -> DriverResult<Swept> {
        pool::sweep(&self.store, live, dry_run)
    }

    fn destroy(&self) -> DriverResult<()> {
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

    fn usage(&self) -> DriverResult<Usage> {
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

/// The image of composefs-rs of the layers `tocs`, whose files `open` gives
/// (by their fs-verity digest and size), and its id.
pub(crate) fn canonical_image_of(
    alg: Algorithm,
    tocs: &[&velarx_storage::Toc],
    open: &dyn Fn(&str, u64) -> std::io::Result<std::fs::File>,
) -> std::io::Result<(Box<[u8]>, String)> {
    velarx_fuse::canonical::image_of(alg, tocs, open)
}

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

/// Why enforced digests refuse an image whose `first` layer image has no
/// fs-verity: the store named is the one that holds that image
/// (`<store>/composefs/layer-*.erofs`), which may be an additional store
/// and not the one whose pool is `own`.
fn no_verity_refusal(first: Option<&Path>, own: &Path) -> String {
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

/// The options of a driver on a scratch store in `dir`, for the tests of what
/// uses one: the image server is the monitor next to the test (the unit tests
/// of this package do not start it; the integration tests build and use the
/// real one).
#[cfg(test)]
pub(crate) fn options_for_tests(dir: &Path) -> ComposefsOptions {
    ComposefsOptions::new(ImageServer::new(
        velarx_base::spawn::binary(),
        dir.join("run"),
        Arc::new(velarx_config::Config::default()),
    ))
}

/// A driver on a scratch store in `dir`, for the tests of what uses one.
#[cfg(test)]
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_driver::StorageDriver;
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;
    use velarx_storage::{FileStore, Toc, TocEntry, TocEntryType};
    use velarx_types::OciDescriptor;

    #[test]
    fn a_refusal_for_no_verity_names_the_store_of_the_image() {
        let own = cfs::pool_dir(Path::new("/var/lib/velarx"));
        let nfs = cfs::layer_image_path(&cfs::pool_dir(Path::new("/mnt/images")), "abc");
        let why = no_verity_refusal(Some(&nfs), &own);
        assert!(why.contains("its store, /mnt/images,"), "{why}");
        let why = no_verity_refusal(None, &own);
        assert!(why.contains("its store, /var/lib/velarx,"), "{why}");
    }

    fn entry(name: &str, t: TocEntryType) -> TocEntry {
        let mut e = velarx_fuse::dir_entry(name);
        e.entry_type = t;
        e
    }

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

    fn file(name: &str, byte: u8) -> TocEntry {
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

    /// A layer image that holds the files `a` (50 bytes) and `b` (a few
    /// blocks) itself: its path (read-only), the table of contents, the
    /// extents and the digest recorded.
    fn held_layer(dir: &Path) -> (PathBuf, Toc, Vec<velarx_db::InlinedFile>, String) {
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

    async fn driver(dir: &Path) -> ComposefsDriver {
        driver_for_tests(dir).await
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
                    status: "ready".into(),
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
        std::io::Read::read_to_string(&mut d.open_object(&key(b"abc"), 3).unwrap(), &mut got)
            .unwrap();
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
        std::io::Read::read_to_end(&mut session.open_content(&key(b"abc")).unwrap(), &mut got)
            .unwrap();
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

    /// `[storage] composefs` and `composefs_digests` reach the driver: what
    /// is probed and what it reports.
    #[tokio::test]
    async fn the_options_are_probed_and_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let d = driver(tmp.path()).await;
        assert_eq!(d.options.enabled, Err("not configured".to_string()));
        assert_eq!(d.options.digests, ComposefsDigests::default());
        let server = d.options.server.clone();
        let off = ComposefsDriver {
            options: ComposefsOptions {
                digests: ComposefsDigests::Require,
                ..ComposefsOptions::for_mode("off", server.clone(), cfs::root_of(d.store.root()))
            },
            ..d
        };
        assert_eq!(
            off.options.enabled,
            Err("[storage] composefs is off".to_string())
        );
        assert!(off.options.kernel_mount.is_err());
        let status = off.status().unwrap();
        assert_eq!(
            status[0],
            ("composefs".into(), "no ([storage] composefs is off)".into())
        );
        assert_eq!(status[2], ("composefs digests".into(), "require".into()));
        assert_eq!(
            ComposefsOptions::for_mode("auto", server.clone(), cfs::root_of(off.store.root()))
                .enabled,
            Ok(()),
            "auto is available"
        );
        assert!(
            ComposefsOptions::for_mode("maybe", server, cfs::root_of(off.store.root()))
                .enabled
                .is_err()
        );
    }

    /// What the kernel says of an EROFS mounted from a file is `yes`; a
    /// failure that says nothing of the kernel is no answer
    /// (`imagemount::refuses_a_file` tells the refusals).
    #[test]
    fn the_mount_of_the_probe_is_yes_or_no_answer() {
        assert_eq!(file_backed_answer(Ok(())).unwrap(), Some(true));
        assert!(file_backed_answer(Err(std::io::Error::other("x"))).is_err());
        assert_eq!(shared_answer(Ok(true)).unwrap(), Some(true));
        assert_eq!(shared_answer(Ok(false)).unwrap(), Some(false));
        assert!(shared_answer(Err(std::io::Error::other("x"))).is_err());
    }

    /// The answers are the features `erofs-file` and `erofs-superblock-share`
    /// of the run root: found once for the images of a boot, then kept.  A
    /// kernel that mounts no file is a reason that names file-backed EROFS and
    /// the kernel that has it.
    #[test]
    fn the_answers_are_features_of_the_run_root() {
        let tmp = tempfile::tempdir().unwrap();
        let run = tmp.path();
        let features = run.join("features");
        let asked = std::cell::Cell::new(0);
        let asked = &asked;
        let probe = |answer: Option<bool>| {
            move || {
                asked.set(asked.get() + 1);
                Ok(answer)
            }
        };
        // an answer is kept: yes
        assert_eq!(file_backed(run, "boot1 /s", probe(Some(true))), Ok(()));
        assert!(features.join("erofs-file-yes").is_file());
        assert!(!features.join("erofs-file-no").exists());
        // and used: the probe is not asked, whatever it would say
        assert_eq!(file_backed(run, "boot1 /s", probe(Some(false))), Ok(()));
        assert_eq!(asked.get(), 1);
        // other images, or another boot, are asked again; no is kept too
        let e = file_backed(run, "boot1 /other", probe(Some(false))).unwrap_err();
        assert!(e.contains("file-backed EROFS") && e.contains("6.12"), "{e}");
        assert_eq!(asked.get(), 2);
        assert!(features.join("erofs-file-no").is_file());
        assert!(!features.join("erofs-file-yes").exists());
        let e = file_backed(run, "boot1 /other", probe(Some(true))).unwrap_err();
        assert!(e.contains("file-backed EROFS"), "{e}");
        assert_eq!(asked.get(), 2, "kept");
        // the sharing of the superblock is a feature of its own, no is not an error
        asked.set(0);
        assert_eq!(
            shared_superblock(run, "boot1 /s", probe(Some(true))),
            Ok(true)
        );
        assert!(features.join("erofs-superblock-share-yes").is_file());
        assert_eq!(
            shared_superblock(run, "boot1 /s", probe(Some(false))),
            Ok(true)
        );
        assert_eq!(asked.get(), 1, "kept");
        assert_eq!(
            shared_superblock(run, "boot1 /other", probe(Some(false))),
            Ok(false)
        );
        assert!(features.join("erofs-superblock-share-no").is_file());
        assert!(!features.join("erofs-superblock-share-yes").exists());
        // a failure that says nothing is not kept, and says why
        std::fs::remove_dir_all(&features).unwrap();
        let failing = || Err(std::io::Error::other("no memory"));
        for e in [
            file_backed(run, "boot1 /s", failing).unwrap_err(),
            shared_superblock(run, "boot1 /s", failing).unwrap_err(),
        ] {
            assert!(
                e.contains("cannot find out") && e.contains("no memory"),
                "{e}"
            );
        }
        assert!(!features.exists());
        // (an answer of the kernel to the image is of the file system it is on)
        assert_eq!(file_backed(run, "boot1 /s", probe(None)), Ok(()));
        assert_eq!(shared_superblock(run, "boot1 /s", probe(None)), Ok(false));
        assert!(!features.exists(), "no answer, nothing kept");
    }

    /// The probes write their image where the images of the store are and
    /// leave nothing there; as root, on the file system of /var/tmp, the
    /// kernel mounts an EROFS from a file and says yes to the first.
    #[test]
    fn the_probes_leave_nothing_in_the_images_directory() {
        let tmp = tempfile::tempdir_in("/var/tmp").unwrap();
        let objects = tmp.path().join("objects");
        let file = file_backed_erofs(&objects);
        let share = shares_superblock(&objects);
        let left: Vec<_> = std::fs::read_dir(cfs::images_dir(&objects))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(left.is_empty(), "{left:?}");
        if !velarx_base::ids::rootful().unwrap_or(false) {
            return eprintln!("skipped: only root mounts an EROFS image: {file:?}");
        }
        eprintln!(
            "the kernel mounts an EROFS image from a file: {file:?}, shares the superblock: {share:?}"
        );
        assert!(share.unwrap().is_some());
        assert_eq!(file.unwrap(), Some(true));
    }

    /// The probe of a store on a tmpfs gets an answer of the kernel, not an
    /// error, and leaves nothing: no from a kernel that reads the image only
    /// through `read_folio`, which a tmpfs has not, yes from a newer one
    /// (Linux 7.4 mounts it).  As root, on a tmpfs mounted for the test.
    #[test]
    fn the_probe_of_a_store_on_tmpfs_answers() {
        if !velarx_base::ids::rootful().unwrap_or(false) {
            return eprintln!("skipped: needs root");
        }
        velarx_base::testing::in_child(|| {
            if !velarx_base::testing::private_namespace() {
                return;
            }
            let tmp = tempfile::tempdir().unwrap();
            rustix::mount::mount(
                "t",
                tmp.path(),
                "tmpfs",
                rustix::mount::MountFlags::empty(),
                None,
            )
            .unwrap();
            let objects = tmp.path().join("objects");
            let answer = file_backed_erofs(&objects);
            eprintln!("a store on tmpfs: {answer:?}");
            assert!(answer.unwrap().is_some());
            assert_eq!(
                std::fs::read_dir(cfs::images_dir(&objects))
                    .unwrap()
                    .count(),
                0
            );
        });
    }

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
            status: "ready".into(),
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

    /// The layer `bytes` as its image: the record, and where the driver finds
    /// the image (in the store of `d`).
    fn a_layer(d: &ComposefsDriver, bytes: &str) -> (LayerKey, LayerRecord, LayerFiles) {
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
            status: "ready".into(),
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

    /// The `verity=` of the overlay is the store's: what it requires, else
    /// whether its file system has fs-verity, asked only then.
    #[test]
    fn the_verity_of_the_overlay_is_the_stores() {
        let never = || -> bool { panic!("the store is not asked") };
        assert_eq!(overlay_verity(VerityMode::Off, true, never), "require");
        assert_eq!(overlay_verity(VerityMode::Require, false, never), "require");
        assert_eq!(overlay_verity(VerityMode::Off, false, never), "off");
        assert_eq!(overlay_verity(VerityMode::On, false, || true), "on");
        assert_eq!(overlay_verity(VerityMode::On, false, || false), "off");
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
            status: "ready".into(),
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
}
