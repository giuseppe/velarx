// SPDX-License-Identifier: Apache-2.0
//! The files of the pool: what `system check` finds in them, how fs-verity
//! is enabled on one that lacks it, and what a collection removes.

use super::NAME;
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tracing::{debug, warn};
use velarx_graph::{
    Collected, DriverError, DriverResult, FileCheck, FileFinding, FilesChecked, Swept, Unenabled,
};
use velarx_storage::{FileStore, Object, VerityMode};

/// What reading a file found wrong with it.
type Verdict = Vec<(&'static str, String)>;

/// What the check says of a sound object that the kernel does not measure,
/// where the store requires fs-verity.
const NO_VERITY: &str = "no_verity";

/// Where the file `key` is: the object of this store, or of the read-only
/// store that has it when this one has none; where this store's would be
/// when none has it.  `key` is the name of an object: the rows name no other.
fn located(store: &FileStore, key: &str) -> (PathBuf, PathBuf) {
    let own = store.object_path(&Object::new(key, false).expect("a recorded file is an object"));
    let path = if own.exists() {
        own.clone()
    } else {
        store.find_additional(key).unwrap_or_else(|| own.clone())
    };
    (own, path)
}

/// What is wrong with the files `files`, as [`velarx_graph::LayerStore::check_files`]
/// says.
pub(super) fn check(
    store: &FileStore,
    verity: VerityMode,
    files: &[(String, u64)],
    full: bool,
    deadline: Option<Instant>,
) -> FilesChecked {
    let mut out = FilesChecked {
        files: vec![FileCheck::default(); files.len()],
        bytes_read: 0,
    };
    let mut to_read = Vec::new();
    for (at, (digest, size)) in files.iter().enumerate() {
        let (own, path) = located(store, digest);
        let found = &mut out.files[at];
        let mut add = |kind: &'static str, message: String| {
            found.findings.push(FileFinding {
                kind: kind.to_string(),
                message,
                path: path.clone(),
                mendable: false,
            });
        };
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                found.missing = true;
                add("object_missing", format!("the object of {digest} is gone"));
                continue;
            }
            Err(e) => {
                add(
                    "unreadable_object",
                    format!("cannot stat the object of {digest}: {e}"),
                );
                continue;
            }
        };
        if !meta.is_file() {
            add(
                "bad_object",
                format!("the object of {digest} is not a regular file"),
            );
        } else if meta.len() != *size {
            add(
                "wrong_size",
                format!(
                    "the object of {digest} has {} bytes, its table says {size}",
                    meta.len()
                ),
            );
        } else if full {
            // (an object of a read-only store is copied by a pull, and cannot be
            // repaired: fs-verity is asked of those of this store alone)
            let required = verity == VerityMode::Require && path == own;
            let object = Object::new(digest, false).expect("a recorded file is an object");
            to_read.push((at, digest.clone(), object, path, (meta.len(), required)));
        }
    }
    for (at, judged) in read_files(to_read, deadline) {
        let found = &mut out.files[at];
        let Some((bytes, verdict)) = judged else {
            found.unread = true;
            continue;
        };
        out.bytes_read += bytes;
        let (own, path) = located(store, &files[at].0);
        found
            .findings
            .extend(verdict.into_iter().map(|(kind, message)| FileFinding {
                kind: kind.to_string(),
                message,
                mendable: kind == NO_VERITY && path == own,
                path: path.clone(),
            }));
    }
    out
}

/// A file to judge: its place in the request, digest, object, path, and its
/// size and whether the store requires fs-verity of it.
type ToRead = (usize, String, Object, PathBuf, (u64, bool));
/// A judged file: its place in the request and (bytes read, verdict); none
/// for a file the deadline came before.
type Judged = (usize, Option<(u64, Verdict)>);

/// Read the files and judge them.
fn read_files(files: Vec<ToRead>, deadline: Option<Instant>) -> Vec<Judged> {
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(4));
    let work = || {
        files
            .into_par_iter()
            .map(|(at, digest, object, path, (size, required))| {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return (at, None);
                }
                let verdict = judge(&digest, &object, &path, (size, required));
                (at, Some((size, verdict)))
            })
            .collect()
    };
    match rayon::ThreadPoolBuilder::new().num_threads(threads).build() {
        Ok(pool) => pool.install(work),
        Err(_) => work(),
    }
}

/// Enable fs-verity on the objects `keys` of this store, as
/// [`velarx_graph::LayerStore::enable_verity`] says.
pub(super) fn enable(
    store: &FileStore,
    verity: VerityMode,
    keys: &[String],
) -> DriverResult<Vec<Result<(), Unenabled>>> {
    let manager = verity
        .manager()
        .ok_or_else(|| DriverError::storage(NAME, "[storage] fsverity is off"))?;
    Ok(keys
        .iter()
        .map(|key| {
            let object = Object::new(key, false).expect("a recorded file is an object");
            enable_one(&manager, key, &object, &store.object_path(&object))
        })
        .collect())
}

/// Enable fs-verity on the object `path`, which the check found whole under
/// the name `digest`, and hold the kernel's measure to the name.
fn enable_one(
    manager: &velarx_storage::FsVerityManager,
    digest: &str,
    object: &Object,
    path: &Path,
) -> Result<(), Unenabled> {
    use std::os::unix::fs::PermissionsExt;
    use velarx_storage::FsVerityError;
    let alg = object.alg();
    let file = std::fs::File::open(path)
        .map_err(|e| Unenabled::Cannot(format!("cannot open the object: {e}")))?;
    let manager = manager.for_algorithm(alg);
    let mut enabled = manager.enable_file(&file, path);
    // (the kernel wants write access to the inode, which a stored object,
    // made read-only, has not: it is given for the call, and enabling makes
    // the object read-only again)
    if let Err(FsVerityError::PermissionDenied) = enabled {
        let stat = |e: std::io::Error| Unenabled::Cannot(format!("cannot change the mode: {e}"));
        let mode = file.metadata().map_err(stat)?.permissions();
        let mut writable = mode.clone();
        writable.set_mode(mode.mode() | 0o200);
        file.set_permissions(writable).map_err(stat)?;
        enabled = manager.enable_file(&file, path);
        if enabled.is_err() {
            // (best effort: the object is as it was)
            let _ = file.set_permissions(mode);
        }
    }
    enabled.map_err(|e| {
        Unenabled::Cannot(match e {
            FsVerityError::NotSupported => "the file system of the store has no fs-verity".into(),
            e => e.to_string(),
        })
    })?;
    let measure = velarx_storage::measure_file(&file)
        .map_err(|e| Unenabled::Cannot(format!("cannot measure the object: {e}")))?;
    // (a file system of small blocks makes another digest than the name)
    if !velarx_storage::canonical_digest(&file, alg) {
        return Err(Unenabled::Cannot(
            "the file system of the store cannot make the fs-verity digest that names the object"
                .into(),
        ));
    }
    let kernel = measure.object().map(|o| o.to_string());
    if kernel.as_deref() == Some(digest) {
        return Ok(());
    }
    Err(Unenabled::Damaged(format!(
        "the object is named {} and, with fs-verity enabled, its digest is {}",
        object.verity,
        kernel.unwrap_or_else(|| measure.to_string())
    )))
}

/// Read the file and recompute its fs-verity digest, which must be the name
/// of the object, `digest` (and what the kernel measures, when the file has
/// fs-verity and blocks of 4096 bytes).  `size` is what the table says and
/// whether the store requires fs-verity: a sound file the kernel does not
/// measure is then `no_verity`.
fn judge(digest: &str, object: &Object, path: &Path, (size, required): (u64, bool)) -> Verdict {
    use std::io::Read;
    let mut out = Verdict::new();
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            out.push((
                "unreadable_object",
                format!("cannot open the object of {digest}: {e}"),
            ));
            return out;
        }
    };
    let alg = object.alg();
    let mut verity = velarx_storage::VerityHasher::new(alg);
    let mut buf = vec![0u8; 256 * 1024];
    let mut read = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                verity.update(&buf[..n]);
                read += n as u64;
            }
            Err(e) => {
                out.push((
                    "unreadable_object",
                    format!("cannot read the object of {digest}: {e}"),
                ));
                return out;
            }
        }
    }
    if read != size {
        out.push((
            "wrong_size",
            format!("the object of {digest} has {read} bytes, its table says {size}"),
        ));
    }
    let computed = verity.finish();
    // (fs-verity of the other hash: the overlay that checks the object
    // against its name refuses it)
    if let Some(other) = velarx_storage::canonical_algorithm(&file).filter(|a| *a != alg) {
        out.push((
            "verity_mismatch",
            format!(
                "the object is named {} and has fs-verity with {}, not {}",
                object.verity,
                velarx_storage::FsVerityHashAlgorithm::of(other).label(),
                velarx_storage::FsVerityHashAlgorithm::of(alg).label()
            ),
        ));
        return out;
    }
    // (a file system of small blocks measures another digest)
    let measure = velarx_storage::measure_file(&file);
    let measured = measure
        .as_ref()
        .ok()
        .filter(|_| velarx_storage::canonical_digest(&file, alg))
        .and_then(|m| m.object())
        .map(|o| o.to_string());
    let sound = computed == digest && measured.as_ref().is_none_or(|m| *m == digest);
    if !sound {
        out.push((
            "verity_mismatch",
            format!(
                "the object is named {} and its fs-verity digest is {}",
                object.verity,
                measured.unwrap_or(computed)
            ),
        ));
    } else if required
        && matches!(
            measure,
            Err(velarx_storage::FsVerityError::NotEnabled
                | velarx_storage::FsVerityError::NotSupported)
        )
    {
        out.push((
            NO_VERITY,
            format!(
                "the object of {digest} is whole but has no fs-verity, which is required: \
                 `velarx system check --repair` enables it"
            ),
        ));
    }
    out
}

/// Remove the objects of `store` that no key of `live` names, and the
/// temporary files of the writers that died, as
/// [`velarx_graph::LayerStore::sweep`] says.
pub(super) fn sweep(
    store: &FileStore,
    live: &HashSet<String>,
    dry_run: bool,
) -> DriverResult<Swept> {
    // (a row that names no object, as the rows of a store of another velarx
    // do, would leave its file to the scan: none is removed)
    if let Some(d) = live.iter().find(|d| Object::new(d, false).is_none()) {
        return Err(DriverError::storage(
            NAME,
            format!(
                "the store records the file `{d}`, which is no fs-verity digest of an object \
                 (fsverity-sha256-12:HEX or fsverity-sha512-12:HEX): the files with no row are \
                 not removed (a store of another velarx: remove it)"
            ),
        ));
    }
    debug!("Scanning for orphaned files on disk");
    let mut swept = Swept::default();
    let prefixes = match std::fs::read_dir(store.root()) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(swept),
        Err(e) => return Err(DriverError::io(NAME, e)),
    };
    for prefix_entry in prefixes {
        let io = |e| DriverError::io(NAME, e);
        let prefix_entry = prefix_entry.map_err(io)?;
        let meta = prefix_entry.metadata().map_err(io)?;
        if !meta.is_dir() {
            // a temporary file of the store itself (a commit that died)
            if dry_run {
                continue;
            }
            if let Ok(Some(size)) = velarx_storage::remove_abandoned(&prefix_entry.path()) {
                swept.bytes_freed += size;
            }
            continue;
        }
        let prefix = prefix_entry.file_name().to_string_lossy().into_owned();
        for file_entry in std::fs::read_dir(prefix_entry.path()).map_err(io)? {
            let file_entry = file_entry.map_err(io)?;
            if !file_entry.file_type().map_err(io)?.is_file() {
                continue;
            }
            let name = file_entry.file_name().to_string_lossy().into_owned();
            // (an object of either algorithm, by the digits of its name:
            // the same content under the other is another object)
            let object = Object::from_rel(Path::new(&format!("{prefix}/{name}")));
            let verity = object.map_or_else(String::new, |o| o.verity);
            let meta = file_entry.metadata().map_err(io)?;
            if !verity.is_empty() {
                if live.contains(&verity) {
                    continue;
                }
            } else {
                if dry_run {
                    continue;
                }
                // a temporary file: removed when no writer holds its
                // lock (the writers that do not take the lock of the
                // store lock their file)
                match velarx_storage::remove_abandoned(&file_entry.path()) {
                    Ok(Some(size)) => {
                        debug!("Removed the temporary file {}", file_entry.path().display());
                        swept.bytes_freed += size;
                    }
                    Ok(None) => {}
                    Err(e) => swept.errors.push(format!(
                        "Failed to remove {}: {e}",
                        file_entry.path().display()
                    )),
                }
                continue;
            }
            if dry_run {
                swept.files += 1;
                swept.bytes_freed += meta.len();
                continue;
            }
            debug!("Removing orphaned file: {}", verity);
            match std::fs::remove_file(file_entry.path()) {
                Ok(()) => {
                    swept.files += 1;
                    swept.bytes_freed += meta.len();
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    warn!("Failed to remove orphaned file {}: {}", verity, e);
                    swept
                        .errors
                        .push(format!("Failed to remove orphaned file {verity}: {e}"));
                }
            }
        }
        // (empty when all went; else it stays)
        if !dry_run {
            let _ = std::fs::remove_dir(prefix_entry.path());
        }
    }
    Ok(swept)
}

/// Remove the objects `keys` of this store, as
/// [`velarx_graph::LayerStore::remove_files`] says.
pub(super) fn remove(store: &FileStore, keys: &[String]) -> Collected {
    let mut removed = Collected::default();
    for key in keys {
        let Some(path) = store.local_path(key) else {
            continue;
        };
        match std::fs::symlink_metadata(&path)
            .and_then(|m| std::fs::remove_file(&path).map(|()| m.len()))
        {
            Ok(len) => {
                debug!("Removed unreferenced file: {key}");
                removed.bytes_freed += len;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                warn!("Failed to remove file {key}: {e}");
                removed
                    .errors
                    .push(format!("Failed to remove file {key}: {e}"));
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use velarx_types::digest::Algorithm;

    /// The kinds `judge` finds for a file with `data` named as `named`.
    fn kinds(named: &[u8], data: &[u8], required: bool) -> Vec<&'static str> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("object");
        std::fs::write(&path, data).unwrap();
        kinds_at(&path, named, required)
    }

    /// The kinds `judge` finds for the file `path` named as `named`.
    fn kinds_at(path: &Path, named: &[u8], required: bool) -> Vec<&'static str> {
        let name = velarx_storage::fsverity_digest_of(Algorithm::Sha256, named);
        let object = Object::new(&name, false).unwrap();
        let size = std::fs::metadata(path).unwrap().len();
        judge(&name, &object, path, (size, required))
            .into_iter()
            .map(|(kind, _)| kind)
            .collect()
    }

    /// A whole file that the kernel does not measure (a temporary directory
    /// has no fs-verity) is found where fs-verity is required, and only
    /// there.
    #[test]
    fn a_whole_file_without_fs_verity_is_found_only_when_required() {
        assert_eq!(kinds(b"data", b"data", true), [NO_VERITY]);
        assert!(kinds(b"data", b"data", false).is_empty());
    }

    /// A file that is not what its name says is damaged, not just unmeasured.
    #[test]
    fn a_damaged_file_stays_damaged_when_required() {
        for required in [false, true] {
            assert_eq!(kinds(b"data", b"dat0", required), ["verity_mismatch"]);
        }
    }

    /// Only a damaged file damages its image.
    #[test]
    fn only_a_missing_fs_verity_leaves_the_image_whole() {
        assert!(!velarx_proto::system::kind_damages(NO_VERITY));
        assert!(velarx_proto::system::kind_damages("verity_mismatch"));
    }

    /// A directory of a file system with fs-verity (`VELARX_VERITY_DIR`),
    /// where fs-verity has to work, or a test would pass for the wrong
    /// reason.
    fn verity_dir() -> Option<tempfile::TempDir> {
        let Some(base) = std::env::var_os("VELARX_VERITY_DIR") else {
            eprintln!("VELARX_VERITY_DIR not set: skipped");
            return None;
        };
        let dir = tempfile::tempdir_in(base).unwrap();
        let probe = dir.path().join("probe");
        std::fs::write(&probe, b"probe").unwrap();
        velarx_storage::VerityMode::Require
            .manager()
            .unwrap()
            .enable(&probe)
            .unwrap();
        assert!(velarx_storage::measure_file(&std::fs::File::open(&probe).unwrap()).is_ok());
        Some(dir)
    }

    /// The repair of a whole file without fs-verity: the kernel measures it
    /// as its name afterwards and the check finds nothing; the digest of a
    /// file that is not whole is found when the kernel measures it.
    #[test]
    fn enabling_fs_verity_makes_the_kernel_measure_the_name() {
        let Some(dir) = verity_dir() else {
            return;
        };
        let manager = velarx_storage::VerityMode::Require.manager().unwrap();
        let name = velarx_storage::fsverity_digest_of(Algorithm::Sha256, b"data");
        let object = Object::new(&name, false).unwrap();
        let path = dir.path().join("object");
        std::fs::write(&path, b"data").unwrap();
        // (read-only, as a stored object is)
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(kinds_at(&path, b"data", true), [NO_VERITY]);
        assert!(enable_one(&manager, &name, &object, &path).is_ok());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o444
        );
        assert!(kinds_at(&path, b"data", true).is_empty());
        // (again: it has it already)
        assert!(enable_one(&manager, &name, &object, &path).is_ok());

        // other bytes under the name: the kernel's measure is not the name
        let other = dir.path().join("other");
        std::fs::write(&other, b"dat0").unwrap();
        assert!(matches!(
            enable_one(&manager, &name, &object, &other),
            Err(Unenabled::Damaged(_))
        ));
        assert_eq!(kinds_at(&other, b"data", true), ["verity_mismatch"]);
    }
}
