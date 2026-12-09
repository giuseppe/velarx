// SPDX-License-Identifier: Apache-2.0
//! What the host says of EROFS: whether the kernel mounts an image from a file, and
//! whether the mounts of one image share a superblock (`[storage] composefs`).

use std::path::Path;
use tracing::debug;
use velarx_fuse::composefs::{self as cfs};

/// Whether the kernel may mount the images (`[storage] composefs`): else
/// why not, and the image server serves them.
pub(super) fn availability(mode: &str) -> Result<(), String> {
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
pub(super) fn native_availability(run_root: &Path, images: &Path) -> Result<bool, String> {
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
pub(super) const PROBE_PREFIX: &str = ".tmp-probe-";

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

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_fuse::composefs::{self as cfs};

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
}
