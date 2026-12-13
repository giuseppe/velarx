// SPDX-License-Identifier: Apache-2.0
//! The reading of the EROFS image of a layer, as `velarx-fuse`
//! (`layer_erofs.rs`) writes it: the superblock, the inodes, the entries of
//! a directory, the attributes, where the content of a file or the target
//! of a link lies.  The bytes may be anything (a store without fs-verity),
//! so every number read from them is checked before it is used, and what is
//! not what the writer makes is refused: compact inodes, shared attributes,
//! blocks of another size, metadata that does not start at block 0.
//!
//! What is found comes back as spans (offset and length) of the image,
//! never as copies or borrows, so that every claim about where it lies is a
//! claim about numbers.
//!
//! Written to be translated (tools/verify): plain integers and slices,
//! index loops, no closure, no iterator adapter, no return inside a loop.
//! That every function returns for every image, and that every span it
//! answers lies inside it, is proved in Lean (tools/verify/erofs-core).

// The forms these lints suggest are ones the proofs would have to model.
#![allow(clippy::manual_div_ceil, clippy::manual_range_contains)]

use crate::{BLOCK, INODE_SIZE, SLOT, XATTR_ENTRY_HEADER, XATTR_HEADER};

/// The largest image that is read (1 GiB).
pub const MAX_IMAGE: usize = 1_073_741_824;

/// Where the superblock is, and its size.
const SUPERBLOCK_OFFSET: usize = 1024;
const SUPERBLOCK_SIZE: usize = 128;
const MAGIC: u32 = 0xE0F5_E1E2;
/// `blkszbits` of a block of [`BLOCK`] bytes.
const BLOCK_BITS: u8 = 12;

/// The layout of an inode whose data is in blocks of its own.
pub const FLAT_PLAIN: u16 = 0;
/// The layout of an inode whose last bytes follow it.
pub const FLAT_INLINE: u16 = 2;
/// The layout of an inode whose data is elsewhere (a stub).
pub const CHUNK_BASED: u16 = 4;

/// The bytes of a chunk-based inode that follow its attributes.
const CHUNK_INDEX: usize = 4;

/// The bits of a mode that say the type, and those of a regular file.
const TYPE_BITS: u16 = 0o170000;
const REGULAR: u16 = 0o100000;

/// The `len` bytes at `off` of the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Where the bytes begin.
    pub off: usize,
    /// How many there are.
    pub len: usize,
}

/// What the superblock says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Super {
    /// The nid of the root.
    pub root: u64,
    /// The number of inodes.
    pub inos: u64,
}

/// An inode: its record, and where what follows it lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inode {
    /// The type and the permissions.
    pub mode: u16,
    /// [`FLAT_PLAIN`], [`FLAT_INLINE`] or [`CHUNK_BASED`].
    pub layout: u16,
    /// The size of the file.
    pub size: u64,
    /// The first block, the device number or the chunk format.
    pub u: u32,
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
    /// The seconds of the modification time.
    pub mtime: u64,
    /// The nanoseconds of the modification time.
    pub nsec: u32,
    /// The number of names.
    pub nlink: u32,
    /// The attributes, after the header of their area (empty for none).
    pub xattrs: Span,
    /// The bytes after the attributes: the last part of the data (inline),
    /// or the chunk index.
    pub tail: Span,
}

/// An entry of a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The inode it names.
    pub nid: u64,
    /// The type of file, as EROFS numbers them.
    pub kind: u8,
    /// Its name.
    pub name: Span,
}

/// An attribute of an inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Xattr {
    /// The index of the prefix of its name.
    pub index: u8,
    /// Its name after the prefix.
    pub name: Span,
    /// Its value.
    pub value: Span,
    /// The position of the next attribute in the area.
    pub next: usize,
}

/// The number of the two bytes at `at`, least significant first.
fn le16(b: &[u8], at: usize) -> u16 {
    (b[at] as u16) + (b[at + 1] as u16) * 256
}

/// The number of the four bytes at `at`, least significant first.
fn le32(b: &[u8], at: usize) -> u32 {
    (le16(b, at) as u32) + (le16(b, at + 2) as u32) * 65536
}

/// The number of the eight bytes at `at`, least significant first.
fn le64(b: &[u8], at: usize) -> u64 {
    (le32(b, at) as u64) + (le32(b, at + 4) as u64) * 4_294_967_296
}

/// Whether `span` lies in `len` bytes.
fn inside(len: usize, span: Span) -> bool {
    span.off <= len && span.len <= len - span.off
}

/// Whether the superblock of `img`, which has room for one, is of the kind
/// the writer makes: the magic of EROFS, blocks of 4096 bytes, inodes and
/// shared attributes from block 0.
fn written_superblock(img: &[u8]) -> bool {
    le32(img, SUPERBLOCK_OFFSET) == MAGIC
        && img[SUPERBLOCK_OFFSET + 12] == BLOCK_BITS
        && le32(img, SUPERBLOCK_OFFSET + 40) == 0
        && le32(img, SUPERBLOCK_OFFSET + 44) == 0
}

/// What the superblock of `img` says: nothing for an image of more than
/// [`MAX_IMAGE`] bytes, one too short to have a superblock, or one whose
/// superblock is not of the kind the writer makes.
pub fn superblock(img: &[u8]) -> Option<Super> {
    let len = img.len();
    if len > MAX_IMAGE || len < SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE {
        None
    } else if written_superblock(img) {
        Some(Super {
            root: le16(img, SUPERBLOCK_OFFSET + 14) as u64,
            inos: le64(img, SUPERBLOCK_OFFSET + 16),
        })
    } else {
        None
    }
}

/// Whether `layout` is one the writer makes.
fn made_layout(layout: u16) -> bool {
    layout == FLAT_PLAIN || layout == FLAT_INLINE || layout == CHUNK_BASED
}

/// The bytes of the area of attributes of an inode that states `icount`:
/// none for 0, else its header and 4 for each unit after the first.
fn area_len(icount: u16) -> usize {
    if icount == 0 {
        0
    } else {
        (icount as usize - 1) * 4 + XATTR_HEADER
    }
}

/// The bytes that follow the attributes of an inode of this layout and size.
fn tail_len(layout: u16, size: u64) -> usize {
    if layout == FLAT_INLINE {
        (size % (BLOCK as u64)) as usize
    } else if layout == CHUNK_BASED {
        CHUNK_INDEX
    } else {
        0
    }
}

/// The inode of the record at `at`, of this layout, with `area` bytes of
/// attributes and `tail` bytes after them, all in the image.
fn record(img: &[u8], at: usize, layout: u16, area: usize, tail: usize) -> Inode {
    let xattrs = if area == 0 {
        Span {
            off: at + INODE_SIZE,
            len: 0,
        }
    } else {
        Span {
            off: at + INODE_SIZE + XATTR_HEADER,
            len: area - XATTR_HEADER,
        }
    };
    Inode {
        mode: le16(img, at + 4),
        layout,
        size: le64(img, at + 8),
        u: le32(img, at + 16),
        uid: le32(img, at + 24),
        gid: le32(img, at + 28),
        mtime: le64(img, at + 32),
        nsec: le32(img, at + 40),
        nlink: le32(img, at + 44),
        xattrs,
        tail: Span {
            off: at + INODE_SIZE + area,
            len: tail,
        },
    }
}

/// The inode `nid` of `img`: nothing when its record, its attributes and
/// its tail are not all in the image, for a compact inode, a layout the
/// writer does not make, or shared attributes.
pub fn inode(img: &[u8], nid: u64) -> Option<Inode> {
    let len = img.len();
    if nid > (len / SLOT) as u64 {
        None
    } else {
        let at = (nid as usize) * SLOT;
        if len - at < INODE_SIZE {
            None
        } else {
            let format = le16(img, at);
            let layout = (format / 2) % 8;
            if format % 2 != 1 || !made_layout(layout) {
                None
            } else {
                let area = area_len(le16(img, at + 2));
                let tail = tail_len(layout, le64(img, at + 8));
                let rest = len - at - INODE_SIZE;
                if area > rest || tail > rest - area {
                    None
                } else if area != 0 && img[at + INODE_SIZE + 4] != 0 {
                    // (the byte after the name filter of the header counts
                    // the shared attributes)
                    None
                } else {
                    Some(record(img, at, layout, area, tail))
                }
            }
        }
    }
}

// The functions below take any `Inode`, not only one `inode` answered: so
// `dir_block_at`, `held` and `link_target` check the tail against the image
// again, and `clip`, which takes any span, adds with a check.

/// The blocks of data of `inode` in an image of `len` bytes, from the first
/// to the one after the last: nothing when there are some and they are not
/// all in the image.
pub fn data_blocks(len: usize, inode: &Inode) -> Option<(u64, u64)> {
    let size = inode.size;
    let block = BLOCK as u64;
    let count = if inode.layout == FLAT_PLAIN {
        size / block + if size % block != 0 { 1 } else { 0 }
    } else if inode.layout == FLAT_INLINE {
        size / block
    } else {
        0
    };
    let start = inode.u as u64;
    match start.checked_add(count) {
        None => None,
        Some(end) => {
            if count != 0 && end > (len / BLOCK) as u64 {
                None
            } else {
                Some((start, end))
            }
        }
    }
}

/// How many blocks of entries the directory `inode` has: those in blocks of
/// the image and the one after the inode.  Nothing when its blocks are not
/// in the image.
pub fn dir_block_count(len: usize, inode: &Inode) -> Option<u64> {
    match data_blocks(len, inode) {
        None => None,
        Some((start, end)) => {
            let tail = if inode.tail.len > 0 { 1 } else { 0 };
            Some(end - start + tail)
        }
    }
}

/// The block `b` of the entries of the directory `inode`: those in blocks
/// first, then the one after the inode.  Nothing past the last one.
pub fn dir_block_at(len: usize, inode: &Inode, b: u64) -> Option<Span> {
    match data_blocks(len, inode) {
        None => None,
        Some((start, end)) => match start.checked_add(b) {
            None => None,
            Some(block) => {
                if block < end {
                    Some(Span {
                        off: (block as usize) * BLOCK,
                        len: BLOCK,
                    })
                } else if block == end && inode.tail.len > 0 && inside(len, inode.tail) {
                    Some(inode.tail)
                } else {
                    None
                }
            }
        },
    }
}

/// How many entries the block of a directory at `block` has: the names
/// follow the headers, so the place of the first name says it.  Nothing for
/// a block that is not one.
pub fn entry_count(img: &[u8], block: Span) -> Option<usize> {
    if !inside(img.len(), block) || block.len < crate::DIRENT_SIZE {
        None
    } else {
        let first = le16(img, block.off + 8) as usize;
        if first == 0 || first % crate::DIRENT_SIZE != 0 {
            None
        } else {
            Some(first / crate::DIRENT_SIZE)
        }
    }
}

/// The first NUL of `from..to`, or `to`.
fn name_end(img: &[u8], from: usize, to: usize) -> usize {
    let mut i = from;
    while i < to && img[i] != 0 {
        i += 1;
    }
    i
}

/// The entry `i` of the block of a directory at `block`, which has `count`
/// ([`entry_count`]).  Its name ends where the next one begins; that of the
/// last at the first NUL or at the end of the block.  Nothing past the last
/// entry, or for one whose header or name is not in the block.
pub fn entry(img: &[u8], block: Span, count: usize, i: usize) -> Option<Entry> {
    if !inside(img.len(), block) || i >= count || i >= block.len / crate::DIRENT_SIZE {
        None
    } else {
        let header = i * crate::DIRENT_SIZE;
        let at = block.off + header;
        let from = le16(img, at + 8) as usize;
        if from > block.len {
            None
        } else {
            let start = block.off + from;
            let end = if i + 1 < count {
                if i + 1 < block.len / crate::DIRENT_SIZE {
                    let to = le16(img, at + crate::DIRENT_SIZE + 8) as usize;
                    if to < from || to > block.len {
                        None
                    } else {
                        Some(block.off + to)
                    }
                } else {
                    None
                }
            } else {
                Some(name_end(img, start, block.off + block.len))
            };
            match end {
                None => None,
                Some(end) => Some(Entry {
                    nid: le64(img, at),
                    kind: img[at + 10],
                    name: Span {
                        off: start,
                        len: end - start,
                    },
                }),
            }
        }
    }
}

/// The attribute at `pos` of the area `area` of an inode (the first is at
/// 0, the others at the `next` of the one before): nothing at the end of
/// the area, or for one that is not all in it.
pub fn xattr_at(img: &[u8], area: Span, pos: usize) -> Option<Xattr> {
    if !inside(img.len(), area) || pos > area.len || area.len - pos < XATTR_ENTRY_HEADER {
        None
    } else {
        let at = area.off + pos;
        let name_len = img[at] as usize;
        let value_len = le16(img, at + 2) as usize;
        let padded = (name_len + value_len + 3) / 4 * 4;
        if padded > area.len - pos - XATTR_ENTRY_HEADER {
            None
        } else {
            let name = at + XATTR_ENTRY_HEADER;
            Some(Xattr {
                index: img[at + 1],
                name: Span {
                    off: name,
                    len: name_len,
                },
                value: Span {
                    off: name + name_len,
                    len: value_len,
                },
                next: pos + XATTR_ENTRY_HEADER + padded,
            })
        }
    }
}

/// The content of the regular file `inode` that an image of `len` bytes
/// holds itself: the bytes after the inode (a file under a block), or blocks
/// of its own.  Nothing for a stub, for what is not a regular file, and for
/// a file that is not where its inode says it is.
pub fn held(len: usize, inode: &Inode) -> Option<Span> {
    if inode.mode & TYPE_BITS != REGULAR {
        None
    } else if inode.layout == FLAT_PLAIN {
        match data_blocks(len, inode) {
            None => None,
            Some((start, _)) => {
                let at = start * (BLOCK as u64);
                if at > len as u64 || inode.size > len as u64 - at {
                    None
                } else {
                    Some(Span {
                        off: at as usize,
                        len: inode.size as usize,
                    })
                }
            }
        }
    } else if inode.layout == FLAT_INLINE
        && inode.size < BLOCK as u64
        && inode.tail.len > 0
        && inside(len, inode.tail)
    {
        Some(inode.tail)
    } else {
        None
    }
}

/// At most `len` bytes from `offset` of `span`: none past its end.
pub fn clip(span: Span, offset: u64, len: usize) -> Span {
    let skip = if offset > span.len as u64 {
        span.len
    } else {
        offset as usize
    };
    let rest = span.len - skip;
    let n = if len < rest { len } else { rest };
    match span.off.checked_add(skip) {
        Some(off) => Span { off, len: n },
        None => Span {
            off: span.off,
            len: 0,
        },
    }
}

/// The target of the link `inode` in an image of `len` bytes: the bytes
/// after the inode, or those of its first block.  Nothing for a link the
/// image does not have whole.
pub fn link_target(len: usize, inode: &Inode) -> Option<Span> {
    if inode.tail.len > 0 {
        if inside(len, inode.tail) {
            Some(inode.tail)
        } else {
            None
        }
    } else {
        match data_blocks(len, inode) {
            None => None,
            Some((start, end)) => {
                if start >= end {
                    None
                } else {
                    let n = if inode.size < BLOCK as u64 {
                        inode.size as usize
                    } else {
                        BLOCK
                    };
                    Some(Span {
                        off: (start as usize) * BLOCK,
                        len: n,
                    })
                }
            }
        }
    }
}

/// Whether the bytes of `at`, which lies in `img`, are `name`.
fn is_name(img: &[u8], at: Span, name: &[u8]) -> bool {
    if at.len != name.len() {
        false
    } else {
        let mut i = 0;
        while i < at.len && img[at.off + i] == name[i] {
            i += 1;
        }
        i == at.len
    }
}

/// Whether the bytes of `at`, which lies in `img`, are not after `name` in
/// the order of the bytes.
fn at_most(img: &[u8], at: Span, name: &[u8]) -> bool {
    let n = if at.len < name.len() {
        at.len
    } else {
        name.len()
    };
    let mut i = 0;
    while i < n && img[at.off + i] == name[i] {
        i += 1;
    }
    if i < n {
        img[at.off + i] < name[i]
    } else {
        at.len <= name.len()
    }
}

/// Whether the block `b` of the directory `inode` begins with a name that
/// is not after `name`.
fn starts_at_most(img: &[u8], inode: &Inode, b: u64, name: &[u8]) -> bool {
    match dir_block_at(img.len(), inode, b) {
        None => false,
        Some(block) => match entry_count(img, block) {
            None => false,
            Some(count) => match entry(img, block, count, 0) {
                None => false,
                Some(first) => at_most(img, first.name, name),
            },
        },
    }
}

/// The nid of the entry `name` of the block of a directory at `block`,
/// looking no further than an entry that is not one.
fn find_in_block(img: &[u8], block: Span, name: &[u8]) -> Option<u64> {
    match entry_count(img, block) {
        None => None,
        Some(count) => {
            let mut i = 0;
            let mut found = None;
            let mut done = false;
            while i < count && !done {
                match entry(img, block, count, i) {
                    None => done = true,
                    Some(e) => {
                        if is_name(img, e.name, name) {
                            found = Some(e.nid);
                            done = true;
                        }
                    }
                }
                i += 1;
            }
            found
        }
    }
}

/// The nid of `name` in the directory `inode`.  The writer sorts the names,
/// so the block is the last that begins at or before the name.
pub fn find(img: &[u8], inode: &Inode, name: &[u8]) -> Option<u64> {
    match dir_block_count(img.len(), inode) {
        None => None,
        Some(count) => {
            let mut lo = 0;
            let mut hi = count;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if starts_at_most(img, inode, mid, name) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if lo == 0 {
                None
            } else {
                match dir_block_at(img.len(), inode, lo - 1) {
                    None => None,
                    Some(block) => find_in_block(img, block, name),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
