// SPDX-License-Identifier: Apache-2.0
//! What the FUSE file system needs of the tree it serves: the images of the
//! layers, read where they are mapped (`erofs_tree::Layers`).  Inode numbers
//! are the tree's.

use fuser::FileType;
use std::time::SystemTime;

/// The attributes of a node, with the owners of the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    pub kind: FileType,
    pub perm: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub rdev: u32,
    pub mtime: SystemTime,
    pub atime: SystemTime,
    pub ctime: SystemTime,
}

/// A time as seconds since the epoch (negative before it) and nanoseconds
/// (0 to 999 999 999, after the seconds).
pub fn unix_parts(t: SystemTime) -> (i64, u32) {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            // (the distance of the oldest time, that of a corrupt image, is
            // 2^63 seconds: one more than the largest signed number)
            let secs = 0i64.saturating_sub_unsigned(d.as_secs());
            match d.subsec_nanos() {
                0 => (secs, 0),
                n => (secs - 1, 1_000_000_000 - n),
            }
        }
    }
}

/// The content of a regular file: a file of the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    pub digest: Option<String>,
    pub size: u64,
    /// The index of the layer that has it, for the fetch of what the store
    /// lacks.
    pub layer: usize,
    /// The image holds the content itself (`Tree::read_held`): nothing to
    /// fetch.
    pub inline: bool,
}

/// What a listing gives an entry to: the offset to go on after it, the
/// inode, the kind and the name; true says the reply is full.
pub type Filler<'a> = dyn FnMut(u64, u64, FileType, &[u8]) -> bool + 'a;

pub trait Tree: Send + Sync + 'static {
    /// The number of nodes, for `statfs`.
    fn nodes(&self) -> u64;

    /// The inode of `name` in the directory `parent`.
    fn lookup(&self, parent: u64, name: &str) -> Option<u64>;

    fn attr(&self, ino: u64) -> Option<Attr>;

    /// The target of a link; an error when the image does not have it.
    fn readlink(&self, ino: u64) -> std::io::Result<Vec<u8>>;

    /// What a regular file holds.
    fn file(&self, ino: u64) -> Option<FileRef>;

    /// At most `len` bytes from `offset` of a regular file the image holds
    /// itself; None when it holds no such file.
    fn read_held(&self, ino: u64, offset: u64, len: usize) -> Option<std::io::Result<Vec<u8>>>;

    /// The entries of a directory from `offset` on, in order, until `f` says
    /// the reply is full.  `offset` is 0 for all of them, else one `f` was
    /// given; what it counts is the tree's own.  An error if `ino` is not a
    /// directory or the image does not have its entries whole.
    fn readdir(&self, ino: u64, offset: u64, f: &mut Filler<'_>) -> std::io::Result<()>;

    /// The attributes that are shown, with their values.
    fn xattrs(&self, ino: u64) -> Option<Vec<(String, Vec<u8>)>>;
}
