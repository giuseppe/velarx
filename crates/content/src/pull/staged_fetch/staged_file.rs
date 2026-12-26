// SPDX-License-Identifier: Apache-2.0
//! The checks of a file a fetcher staged: opened beneath the staging directory, measured against its name.

use super::staging::LayerStaging;
use crate::pull::session::Session;
use crate::stager::staged_rel;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use velarx_types::digest::Digest;
use velarx_types::{ImageError, ImageResult};

/// Give the staged file of `key` to `sink`: the sink commits it where it is
/// staged (a session) or takes the bytes and the name goes (the staging of a
/// lazy pull, whose containers find the file there, keeps it).  `named`: the
/// name and size of a file known by its fs-verity digest `key`.
pub(super) fn give(
    layer: &Arc<LayerStaging>,
    key: &str,
    named: Option<(&str, u64)>,
    sink: &Arc<Session>,
    owner: (bool, u32),
) -> ImageResult<()> {
    // (measured, not believed: what the kernel does not measure is read by
    // the replay or the commit, once)
    let file = match check_staged(&layer.dir, key, owner) {
        Ok(file) => file,
        // (the staging of a layer a lazy pull staged is shared: the commit
        // of a lazy layer that has the file too may take it, linking it
        // into the store before its staged name goes.  The session counts
        // on the store's object then, or stages a copy of it, checked)
        Err(e) => match named {
            Some((_, size)) if sink.holds(key, size)? => return Ok(()),
            _ => return Err(e),
        },
    };
    sink.adopt_staged(layer, &file, key, named.map(|(name, _)| name))
        .map_err(|e| match e.kind() {
            // (the copy a pull makes of it reads it)
            std::io::ErrorKind::InvalidData => {
                reject_staged(&layer.dir, key);
                ImageError::Contradicted(format!(
                    "the staged file {key} is not what its name says: {e}"
                ))
            }
            _ => ImageError::from(e),
        })?;
    Ok(())
}

/// A fetcher staged a file that is not what its name says: the name goes,
/// or the next fetcher would find "a name that exists is success" and say
/// `staged` of the same bad file.
fn reject_staged(dir: &File, key: &str) {
    if let Some(rel) = staged_rel(key) {
        let _ = rustix::fs::unlinkat(dir, rel.as_str(), rustix::fs::AtFlags::empty());
    }
}

/// The staged file of `key`, opened, and measured against its name: an
/// fs-verity key by the digest the kernel measures, when it measures one.
/// What the kernel does not measure is not read here: the commit checks it,
/// in the one pass that copies it (or the replay that read it does), so a
/// file is never hashed twice.  `owner`: whether the store has fs-verity
/// and the user of the engine, who owns what a fetcher stages.  Where the
/// store has fs-verity
/// every fetcher seals what it stages, so a file of an fs-verity key that the
/// kernel does not measure is not what the fetcher says.  A file that is not
/// what its name says loses the name.
pub(super) fn check_staged(
    dir: &File,
    key: &str,
    (verity, euid): (bool, u32),
) -> ImageResult<File> {
    let checked = open_staged(dir, key, euid).and_then(|file| {
        let want = Digest::parse_key(key)
            .map_err(|_| ImageError::Layer(format!("{key} is not the digest of a file")))?;
        let measured = want
            .is_fsverity()
            .then(|| kernel_object(&file, want.alg()))
            .flatten();
        if verity && want.is_fsverity() && measured.is_none() {
            return Err(ImageError::Contradicted(format!(
                "the staged file {key} has no fs-verity, which the store asks of it"
            )));
        }
        match is_named_by(&want, measured.as_deref()) {
            true => Ok(file),
            false => Err(ImageError::Contradicted(format!(
                "the staged file {key} is not what its name says"
            ))),
        }
    });
    if checked.is_err() {
        reject_staged(dir, key);
    }
    checked
}

/// A file a lazy pull keeps where it is staged is made read-only by the
/// engine (no fetcher can change the mode afterwards: its seccomp list has no
/// `chmod`); one an eager pull gives to its session is made so by the commit,
/// which may enable fs-verity on it first (that needs write permission).
pub(super) fn lazy_read_only(file: &File) -> ImageResult<()> {
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(
        velarx_storage::OBJECT_MODE,
    ))
    .map_err(ImageError::from)
}

/// Whether a file with the kernel's measure `measured` (none: the kernel
/// does not measure it) may be the file named `want`.
pub(super) fn is_named_by(want: &Digest, measured: Option<&str>) -> bool {
    measured.is_none_or(|m| Digest::parse_key(m).ok().as_ref() == Some(want))
}

/// The staged file of `key`, opened beneath the layer's staging directory:
/// a regular file of this user with one name, nothing a fetcher could point
/// elsewhere.
pub(crate) fn open_staged(dir: &File, key: &str, euid: u32) -> ImageResult<File> {
    let rel = staged_rel(key)
        .ok_or_else(|| ImageError::Layer(format!("{key} is not the digest of a file")))?;
    open_beneath(dir, &rel, key, euid)
}

/// The object of the store a staged file is, as the kernel measures it
/// when the fetcher enabled fs-verity.
fn kernel_object(file: &File, alg: velarx_types::digest::Algorithm) -> Option<String> {
    velarx_storage::measure_file(file)
        .ok()
        .and_then(|m| m.object().map(|o| o.to_string()))
        .filter(|o| object_alg(o) == Some(alg))
}

/// The algorithm of an object's name.
fn object_alg(object: &str) -> Option<velarx_types::digest::Algorithm> {
    Digest::parse_fsverity(object).ok().map(|d| d.alg())
}

/// The bytes of the file `rel` of the layer's staging directory, at most
/// `max`.
pub(super) fn read_beneath(dir: &File, rel: &str, max: u64, euid: u32) -> ImageResult<Vec<u8>> {
    use std::io::Read;
    let file = open_beneath(dir, rel, rel, euid)?;
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(ImageError::Contradicted(format!(
            "the {rel} a fetcher made is larger than {max} bytes"
        )));
    }
    Ok(bytes)
}

/// The file `rel` beneath the staging directory `dir`, as [`open_staged`]
/// opens it (`euid`: the user of the engine).
fn open_beneath(dir: &File, rel: &str, key: &str, euid: u32) -> ImageResult<File> {
    let fd = velarx_sys::fs::openat2_retry(
        dir.as_fd(),
        rel,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|e| ImageError::Layer(format!("the staged file {key}: {e}")))?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.nlink() != 1 || meta.uid() != euid {
        return Err(ImageError::Layer(format!(
            "the staged file {key} is not a plain file of the staging"
        )));
    }
    Ok(file)
}
