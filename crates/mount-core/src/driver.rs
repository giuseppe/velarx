// SPDX-License-Identifier: Apache-2.0
//! What the composefs driver makes of a request for a mount, before it
//! opens a file: whether it refuses, whether the kernel mounts the layers
//! or the image server serves them, whether the layers are idmapped, the
//! `verity=` of the overlay and which digests the images are held to.
//! The driver (`velarx-core`, storage_driver/composefs) gathers the facts
//! (it looks at the files and the options) and writes the words of the
//! refusals; this decides, from flags and counts only.
//!
//! 1. The digests are enforced (`enforced`) when the start asked for it
//!    or the store requires it (`[storage] composefs_digests`).  An
//!    enforced mount is refused, or its overlay has `verity=require` and
//!    each layer image is measured strictly against exactly one list of
//!    digests of the manifest per layer (`held`, `strict`).
//! 2. An image that is not all in the store (a lazy pull) is never started
//!    enforced: the kernel cannot check the files it lacks.
//! 3. The kernel mounts the layers exactly when this process can mount an
//!    EROFS image, the image is whole, and the mapping of the container
//!    does not squash the owners it does not map; the layers are idmapped
//!    exactly when the kernel mounts them and the container has a mapping.
//! 4. The overlay has `verity=on` only where the store asks for it and its
//!    file system has fs-verity.
//!
//! The code is a chain of tests over flags: no loop, no closure, no
//! iterator, so that Aeneas can translate it (tools/verify).

/// What `[storage] fsverity` and `fsverity_require` make of the files of
/// the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fsverity {
    /// None.
    Off,
    /// Where the file system has it.
    On,
    /// Every file must have it.
    Require,
}

/// The `verity=` option of the overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayVerity {
    /// `off`.
    Off,
    /// `on`: a file that has fs-verity is checked.
    On,
    /// `require`: a file with no fs-verity is refused.
    Require,
}

/// What the driver found out about a request.
#[derive(Debug, Clone, Copy)]
pub struct Ask {
    /// The plan is for a start, not for the create of a container.
    pub at_start: bool,
    /// The request asks for enforced digests.
    pub asked: bool,
    /// `[storage] composefs_digests` is `require`.
    pub digests_require: bool,
    /// Every file of the image is in the store (the image is not lazy).
    pub complete: bool,
    /// The number of layers of the image.
    pub layers: usize,
    /// The most layers an overlay takes with the data-only layers.
    pub limit: usize,
    /// This process can mount an EROFS image from a file.
    pub native_ok: bool,
    /// The container has a user namespace mapping.
    pub mapping: bool,
    /// That mapping shows what it does not map as the root of the
    /// container (squashes).
    pub squash: bool,
    /// The ids the engine shows do not cover every owner of the image.
    pub owners_unmapped: bool,
    /// The first layer image has fs-verity.
    pub has_verity: bool,
    /// The file system of the first image takes no fs-verity (see
    /// `reads_unmeasurable`).
    pub unmeasurable: bool,
    /// What the store does with fs-verity.
    pub fsverity: Fsverity,
    /// The file system of the store has fs-verity (see `reads_store`).
    pub store_has_verity: bool,
}

/// Why a mount is refused, in the order the tests are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Enforced at a start, and the image is not all in the store.
    Lazy,
    /// More layers than the overlay takes.
    TooManyLayers,
    /// An owner of the image is not shown.
    OwnersUnmapped,
    /// Enforced, and the store has no fs-verity to enforce with.
    NoVerity,
}

/// What the driver mounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// The kernel mounts the layers (else the image server serves them).
    pub kernel: bool,
    /// The layers are mounted with the mapping of the container.
    pub idmapped: bool,
    /// The `verity=` of the overlay.
    pub verity: OverlayVerity,
}

/// Whether the digests are enforced: the start asked, or the store
/// requires it.
pub fn enforced(asked: bool, digests_require: bool) -> bool {
    asked || digests_require
}

/// Whether `Ask::store_has_verity` is read: only an overlay that is not
/// enforced and whose store asks for fs-verity where it can has to know
/// (the driver probes the store only then).
pub fn reads_store(asked: bool, digests_require: bool, fsverity: Fsverity) -> bool {
    !enforced(asked, digests_require) && matches!(fsverity, Fsverity::On)
}

/// Whether `Ask::unmeasurable` is read: only the start of an enforced
/// mount whose first image has no fs-verity (the driver opens the image
/// only then).
pub fn reads_unmeasurable(
    at_start: bool,
    asked: bool,
    digests_require: bool,
    has_verity: bool,
) -> bool {
    at_start && enforced(asked, digests_require) && !has_verity
}

/// The `verity=` of the overlay: `require` when the digests are enforced
/// or the store requires fs-verity, `on` where the store asks for it and
/// its file system has it, else `off`; never what an image happens to
/// have.
fn overlay_verity(enforced: bool, fsverity: Fsverity, store_has_verity: bool) -> OverlayVerity {
    if enforced {
        return OverlayVerity::Require;
    }
    match fsverity {
        Fsverity::Require => OverlayVerity::Require,
        Fsverity::Off => OverlayVerity::Off,
        Fsverity::On => {
            if store_has_verity {
                OverlayVerity::On
            } else {
                OverlayVerity::Off
            }
        }
    }
}

/// A lazy image at a start whose digests are enforced.
fn is_lazy_at_start(at_start: bool, enforce: bool, complete: bool) -> bool {
    at_start && enforce && !complete
}

/// Enforced digests with no fs-verity to rest on: the first image has none,
/// and this is not a start at which the measure of the image will say what
/// is wrong (a start of a file system that takes fs-verity).  The create is
/// refused here, with the store named.
fn lacks_verity(enforce: bool, has_verity: bool, at_start: bool, unmeasurable: bool) -> bool {
    enforce && !has_verity && !(at_start && !unmeasurable)
}

/// The kernel mounts the layers: this process can, the image is whole, and
/// the mapping of the container does not squash the owners it does not map.
fn mounts_by_kernel(native_ok: bool, complete: bool, mapping: bool, squash: bool) -> bool {
    native_ok && complete && !(mapping && squash)
}

/// The layers are idmapped: the kernel mounts them for a container with a
/// mapping.
fn is_idmapped(kernel: bool, mapping: bool) -> bool {
    kernel && mapping
}

/// What the driver mounts, or why it refuses.
pub fn plan(a: &Ask) -> Result<Plan, Refusal> {
    let enforce = enforced(a.asked, a.digests_require);
    if is_lazy_at_start(a.at_start, enforce, a.complete) {
        return Err(Refusal::Lazy);
    }
    if a.layers > a.limit {
        return Err(Refusal::TooManyLayers);
    }
    if a.owners_unmapped {
        return Err(Refusal::OwnersUnmapped);
    }
    if lacks_verity(enforce, a.has_verity, a.at_start, a.unmeasurable) {
        return Err(Refusal::NoVerity);
    }
    let kernel = mounts_by_kernel(a.native_ok, a.complete, a.mapping, a.squash);
    Ok(Plan {
        kernel,
        idmapped: is_idmapped(kernel, a.mapping),
        verity: overlay_verity(enforce, a.fsverity, a.store_has_verity),
    })
}

/// What the images are held to at a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// The digest the engine recorded for the image, nothing of the
    /// manifest.
    Recorded,
    /// Exactly one list of digests of the manifest for each layer.
    OnePerLayer,
}

/// Why the lists of a start are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldRefusal {
    /// The store enforces the digests and the start gave none.
    NotGiven,
    /// The start gave a number of lists that is not the number of layers.
    Count,
}

/// What the images are held to: `asked` is that the start enforces, and
/// `supplied` the number of lists it gave (read only when it asks).
pub fn held(
    asked: bool,
    digests_require: bool,
    supplied: usize,
    layers: usize,
) -> Result<Held, HeldRefusal> {
    if !asked {
        if digests_require {
            return Err(HeldRefusal::NotGiven);
        }
        return Ok(Held::Recorded);
    }
    if supplied == layers {
        Ok(Held::OnePerLayer)
    } else {
        Err(HeldRefusal::Count)
    }
}

/// Whether the driver says it measured the digests (`Lowers::measured`): the
/// images were held to the lists of the manifest.
pub fn measures(held: Held) -> bool {
    matches!(held, Held::OnePerLayer)
}

/// Whether an image without fs-verity is refused when it is measured: the
/// digests of the manifest are enforced, or the store requires fs-verity.
pub fn strict(held: Held, fsverity: Fsverity) -> bool {
    match held {
        Held::OnePerLayer => true,
        Held::Recorded => matches!(fsverity, Fsverity::Require),
    }
}

#[cfg(test)]
mod tests;
