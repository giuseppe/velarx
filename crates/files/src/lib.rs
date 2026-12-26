// SPDX-License-Identifier: Apache-2.0
//! Files and directories of velarx that are not the store's own: the
//! directories a process holds while it works (`holds`), lock files
//! (`locks`), sparse copies (`sparse`), the cache directories of the
//! builds (`build_cache`), and how the objects of a store are read back
//! (`ObjectOpener`).  No database, no storage driver: what the store, the
//! engine and `velarx-build` all use.

pub mod build_cache;
pub mod holds;
pub mod locks;
pub mod sparse;

use std::io;

/// Where the bytes of the objects of a store are read back from: the file
/// store itself, or a storage driver that holds them (the read-back seam of
/// `velarx_graph::LayerStore::open_object`).  What reads the content of
/// a stored layer (the tar of a push, a save, an export) takes this, never a
/// path of the engine's own store.
pub trait ObjectOpener: Send + Sync {
    /// The object `key` (its fs-verity digest, the key the table of contents
    /// of a layer names it by) as a regular file of exactly `size` bytes.
    /// An object that is not there is `NotFound`; a key that is no digest of
    /// an object, a name that is not a regular file, and a size that is not
    /// the stored one are errors too, whatever the key is.
    fn object_file(&self, key: &str, size: u64) -> io::Result<std::fs::File>;
}
