// SPDX-License-Identifier: Apache-2.0
//! What the engine decides when it stacks the layers a storage driver
//! answers (`Root::Lowers`) into the overlay of a container's root file
//! system or of an image mount.  A driver is not trusted to name a safe
//! directory, to say what enforces the digests, or to know where the id
//! mapping must be, so the engine decides, once, here:
//!
//! 1. `decide` returns, whatever the layers.
//! 2. The id mapping is on the lowers, never on the overlay: it is
//!    `idmapped` exactly when there is a lower and every lower says its
//!    ids are the container's.  The flags of the data-only layers do not
//!    count: the ownership of a file comes from the layers of metadata.
//! 3. The digests are enforced exactly when the driver measured them
//!    (`measured`): by the kernel (`Verity::Kernel`), or, when the layers
//!    above the lowest hold no stubs the overlay follows and a server
//!    serves them, by the kernel for the data-only layers and by the
//!    server for the files of the others (`Verity::OnOpen`).
//! 4. Whenever the digests are enforced the overlay is mounted with
//!    `verity=require` (`require`), whatever option the driver gave: the
//!    monitor refuses an attached mount that lacks it.
//! 5. The directory of a layer (`sub`) is a path of the mount of the layer:
//!    it is empty (the mount itself) or made of components that are neither
//!    empty nor `..` (so not absolute either).  `decide` refuses a layer
//!    that is not, and says which, so that a store that answers
//!    `../../etc` never makes a directory of the host a layer.
//!
//! The code is plain loops over a flag, so that Aeneas can translate it
//! (tools/verify): `while i < n && ok`, no `loop`, no return or `?` in a
//! loop, no closure, no iterator.

pub mod driver;

/// A layer of the answer of a driver: what the engine reads of it.
#[derive(Debug, Clone)]
pub struct Layer {
    /// Its ids are the container's (the mount is idmapped or its server
    /// translates them).
    pub mapped: bool,
    /// Its directory in its mount, as the driver wrote it (bytes: the code
    /// is translated, and a slice of slices is not).
    pub sub: Vec<u8>,
}

/// What enforces the digests of what is mounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verity {
    /// Nothing: the driver measured no digest.
    None,
    /// The kernel, for every file the overlay opens.
    Kernel,
    /// The kernel for the data-only layers, a server for the other layers.
    OnOpen,
}

/// The layer a refused answer is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Escape {
    /// It is one of the data-only layers (else one of the lowers).
    pub data: bool,
    /// Its place in its list, the first being 0.
    pub index: usize,
}

/// What the engine does with the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// The container's id mapping is on the lowers: the overlay says so.
    pub idmapped: bool,
    /// What enforces the digests.
    pub verity: Verity,
    /// The overlay is mounted with `verity=require`.
    pub require: bool,
}

/// Whether `sub` is a directory of its mount: it is empty, or made of
/// components (between `/`) that are neither empty nor `..`.
pub fn beneath(sub: &[u8]) -> bool {
    if sub.is_empty() {
        return true;
    }
    // the component being read: its length and whether it is only dots
    let mut ok = true;
    let mut len = 0usize;
    let mut dots = true;
    let mut i = 0;
    while ok && i < sub.len() {
        if sub[i] == b'/' {
            ok = len > 0 && !(len == 2 && dots);
            len = 0;
            dots = true;
        } else {
            len += 1;
            dots = dots && sub[i] == b'.';
        }
        i += 1;
    }
    ok && len > 0 && !(len == 2 && dots)
}

/// The place of the first layer whose directory is not beneath its mount,
/// or the number of layers.
fn first_escape(layers: &[Layer]) -> usize {
    let mut i = 0;
    while i < layers.len() && beneath(&layers[i].sub) {
        i += 1;
    }
    i
}

/// Whether there is a layer and every layer says its ids are the
/// container's.
fn all_mapped(layers: &[Layer]) -> bool {
    let mut ok = !layers.is_empty();
    let mut i = 0;
    while ok && i < layers.len() {
        ok = layers[i].mapped;
        i += 1;
    }
    ok
}

/// What the engine does with the answer of a driver: the `lowers` (the top
/// one first) and the data-only layers `datas`; `measured` is true when the
/// driver measured the digests of the layers, `lowest_stubs` when only the
/// lowest layer's stubs are followed into the data-only layers.  An error
/// names the first layer whose directory is not beneath its mount.
pub fn decide(
    lowers: &[Layer],
    datas: &[Layer],
    measured: bool,
    lowest_stubs: bool,
) -> Result<Decision, Escape> {
    let lower = first_escape(lowers);
    let data = first_escape(datas);
    if lower < lowers.len() {
        return Err(Escape {
            data: false,
            index: lower,
        });
    }
    if data < datas.len() {
        return Err(Escape {
            data: true,
            index: data,
        });
    }
    let verity = if !measured {
        Verity::None
    } else if lowest_stubs && lowers.len() > 1 {
        Verity::OnOpen
    } else {
        Verity::Kernel
    };
    Ok(Decision {
        idmapped: all_mapped(lowers),
        verity,
        require: measured,
    })
}

#[cfg(test)]
mod walk;
