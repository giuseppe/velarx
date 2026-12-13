// SPDX-License-Identifier: Apache-2.0
//! The arithmetic of the EROFS image of a layer (`velarx-fuse`,
//! `layer_erofs.rs`).  The sizes it works from come from the table of
//! contents of a layer nobody vouched for: the length of a name, of an
//! attribute and of its value, the number of entries of a directory, the
//! size of a file.  Where each part of an inode goes, how many blocks a
//! file takes, which entries fit in a block of a directory, how big the
//! attributes are and where the data begins is decided here, on numbers,
//! with every sum checked: an image that would not be addressable is
//! refused, never wrapped.  Which files an image holds
//! (`velarx-inline-core`), the writing of the bytes of the image and the
//! tree stay in the shell.  The reading of an image is [`read`].
//!
//! Written to be translated (tools/verify): plain integers and slices,
//! index loops, no closure, no iterator adapter, no return inside a loop.
//! That every function returns for every input, and what it answers, is
//! proved in Lean (tools/verify/erofs-core).

// The library calls these lints suggest (`Option::map` with a closure,
// `is_multiple_of`) are ones the proofs would have to model.
#![allow(clippy::manual_map, clippy::manual_is_multiple_of)]

pub mod read;

/// The size of a block of the image (`blkszbits` 12).
pub const BLOCK: usize = 4096;

/// What an inode is placed on: the offsets of inodes are multiples of it,
/// and a nid is an offset in these units.
pub const SLOT: usize = 32;

/// The size of the (extended) inode record.
pub const INODE_SIZE: usize = 64;

/// The size of the header of a directory entry; the name follows the
/// headers of its block.
pub const DIRENT_SIZE: usize = 12;

/// The longest name of a directory entry, and of the part of an attribute
/// name after its prefix: both lengths are a byte.
pub const MAX_NAME: usize = 255;

/// The longest value of an attribute: its length is two bytes.
pub const MAX_VALUE: usize = 65535;

/// The size of the header of the attributes of an inode, and of the header
/// of each attribute.
pub const XATTR_HEADER: usize = 12;
/// The size of the header of one attribute.
pub const XATTR_ENTRY_HEADER: usize = 4;

/// The most an inode record may have after its 64 bytes and its attributes,
/// so that the record is inside its block.
const ROOM: usize = BLOCK - INODE_SIZE;

/// `x` rounded up to a multiple of `unit`: nothing if `unit` is 0 or the
/// multiple is not a number.
pub fn align_up(x: usize, unit: usize) -> Option<usize> {
    if unit == 0 {
        None
    } else {
        let rest = x % unit;
        if rest == 0 {
            Some(x)
        } else {
            x.checked_add(unit - rest)
        }
    }
}

/// How many blocks `bytes` bytes take; nothing if the number does not fit
/// a `usize`.
pub fn blocks_of(bytes: u64) -> Option<usize> {
    let whole = bytes / (BLOCK as u64);
    let n = if bytes % (BLOCK as u64) == 0 {
        whole
    } else {
        whole + 1
    };
    if n > usize::MAX as u64 {
        None
    } else {
        Some(n as usize)
    }
}

/// Whether `tail` bytes after an inode and `xattrs` bytes of attributes
/// end inside the block the inode begins: 64 + `xattrs` + `tail` is at
/// most a block, and `tail` is less than one.
pub fn fits_in_block(xattrs: usize, tail: usize) -> bool {
    xattrs <= ROOM && tail <= ROOM - xattrs
}

/// How the data of an inode is stored: `inline` bytes `tail` after the
/// inode and its attributes, and `blocks` blocks of its own after the
/// inodes; `size` is the size the inode states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    /// The tail is in the block of the inode (layout flat inline); else
    /// the data is in blocks of its own (flat plain).
    pub inline: bool,
    /// The size of the file, as the inode states it.
    pub size: u64,
    /// The bytes that follow the inode and its attributes (when `inline`).
    pub tail: usize,
    /// The blocks of data of its own.
    pub blocks: usize,
}

/// The shape of a directory of `count` blocks of entries, the last of
/// `last` bytes, with `xattrs` bytes of attributes: the last block is the
/// tail when it fits after the inode.  Nothing for no block or a size that
/// is not a number.
pub fn dir_shape(count: usize, last: usize, xattrs: usize) -> Option<Shape> {
    if count == 0 {
        None
    } else {
        let full = count - 1;
        match (full as u64).checked_mul(BLOCK as u64) {
            None => None,
            Some(bytes) => match bytes.checked_add(last as u64) {
                None => None,
                Some(size) => {
                    if fits_in_block(xattrs, last) {
                        Some(Shape {
                            inline: true,
                            size,
                            tail: last,
                            blocks: full,
                        })
                    } else {
                        Some(Shape {
                            inline: false,
                            size,
                            tail: 0,
                            blocks: count,
                        })
                    }
                }
            },
        }
    }
}

/// The shape of a symbolic link whose target has `len` bytes, with
/// `xattrs` bytes of attributes: inline when it fits after the inode, else
/// one block; nothing for a target longer than a block.
pub fn symlink_shape(len: usize, xattrs: usize) -> Option<Shape> {
    if len > BLOCK {
        None
    } else if fits_in_block(xattrs, len) {
        Some(Shape {
            inline: true,
            size: len as u64,
            tail: len,
            blocks: 0,
        })
    } else {
        Some(Shape {
            inline: false,
            size: len as u64,
            tail: 0,
            blocks: 1,
        })
    }
}

/// The shape of a regular file the image holds, of `size` bytes, with
/// `xattrs` bytes of attributes: inline when it fits after the inode, else
/// as many blocks as it takes; nothing if that is not a number.
pub fn file_shape(size: u64, xattrs: usize) -> Option<Shape> {
    if size <= ROOM as u64 && fits_in_block(xattrs, size as usize) {
        Some(Shape {
            inline: true,
            size,
            tail: size as usize,
            blocks: 0,
        })
    } else {
        match blocks_of(size) {
            None => None,
            Some(blocks) => Some(Shape {
                inline: false,
                size,
                tail: 0,
                blocks,
            }),
        }
    }
}

/// Where an inode record goes: its `offset` and the `end` of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spot {
    /// Where the record begins.
    pub offset: usize,
    /// The place after the record.
    pub end: usize,
}

/// Where a record of `record` bytes goes when the one before ends at
/// `cursor`: at the next slot, and, when it would cross the end of a block
/// though it can fit in one, at the next block.  Nothing if an offset is
/// not a number.
pub fn place(cursor: usize, record: usize) -> Option<Spot> {
    match align_up(cursor, SLOT) {
        None => None,
        Some(slot) => {
            let at = if record <= BLOCK && slot % BLOCK + record > BLOCK {
                align_up(slot, BLOCK)
            } else {
                Some(slot)
            };
            match at {
                None => None,
                Some(offset) => match offset.checked_add(record) {
                    None => None,
                    Some(end) => Some(Spot { offset, end }),
                },
            }
        }
    }
}

/// The block where the data of the inodes begins: the first whole block
/// after the last record, which ends at `cursor`.
pub fn first_data_block(cursor: usize) -> usize {
    if cursor % BLOCK == 0 {
        cursor / BLOCK
    } else {
        cursor / BLOCK + 1
    }
}

/// The blocks given to an inode: its address and the block after them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// The number of the first block.
    pub blkaddr: u32,
    /// The number of the block after the last one given.
    pub next: usize,
}

/// The `blocks` blocks of an inode, given from block `block`: their
/// address (0 when there are none) and the first block after them.
/// Nothing if the address or the end is not a number.
pub fn give_blocks(block: usize, blocks: usize) -> Option<Run> {
    if blocks == 0 {
        Some(Run {
            blkaddr: 0,
            next: block,
        })
    } else if block > u32::MAX as usize {
        None
    } else {
        match block.checked_add(blocks) {
            None => None,
            Some(next) => Some(Run {
                blkaddr: block as u32,
                next,
            }),
        }
    }
}

/// The size of an image: its blocks (at least one) and its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    /// The blocks of the image (at least one).
    pub blocks: u32,
    /// The bytes of the image: the blocks times the block size.
    pub bytes: usize,
}

/// The size of an image whose blocks end at block `end`: nothing if the
/// blocks do not fit the 32 bits of the superblock or the bytes do not
/// fit a `usize`.
pub fn image_size(end: usize) -> Option<Size> {
    let total = if end == 0 { 1 } else { end };
    if total > u32::MAX as usize {
        None
    } else {
        match total.checked_mul(BLOCK) {
            None => None,
            Some(bytes) => Some(Size {
                blocks: total as u32,
                bytes,
            }),
        }
    }
}

/// The nid of the inode at `offset`: its slot.
pub fn nid_of(offset: usize) -> u64 {
    (offset / SLOT) as u64
}

/// The nid of the root, as the superblock has it (16 bits): nothing if the
/// root is further.
pub fn root_nid(offset: usize) -> Option<u16> {
    let nid = offset / SLOT;
    if nid > u16::MAX as usize {
        None
    } else {
        Some(nid as u16)
    }
}

/// The bytes one attribute takes in the area of an inode: the 4 of its
/// header, the `name_len` bytes of its name after the prefix, the
/// `value_len` of its value, padded to 4.  Nothing if the name is longer
/// than 255 bytes or the value than 65535.
pub fn xattr_entry_len(name_len: usize, value_len: usize) -> Option<usize> {
    if name_len > MAX_NAME || value_len > MAX_VALUE {
        None
    } else {
        align_up(XATTR_ENTRY_HEADER + name_len + value_len, 4)
    }
}

/// The count the inode states for an area of attributes of `area` bytes
/// (the header and the attributes): the header is 12 bytes and each unit
/// of 4 after it is counted, the header as one.  Nothing for an area
/// shorter than its header or one the count of which is not 16 bits.
pub fn xattr_icount(area: usize) -> Option<u16> {
    if area < XATTR_HEADER {
        None
    } else {
        let count = (area - XATTR_HEADER) / 4 + 1;
        if count > u16::MAX as usize {
            None
        } else {
            Some(count as u16)
        }
    }
}

/// A block of directory entries: the entries before `end` and after the
/// ones of the blocks before it, and the `bytes` they take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    /// The place after the last entry of the block.
    pub end: usize,
    /// The bytes the entries of the block take.
    pub bytes: usize,
}

/// The block of entries that begins at entry `from`: as many entries as
/// fit in a block of the image, each its 12 bytes of header and its name
/// (`lens` has the length of the name of each entry), so it has one entry
/// at least when there is one.  Nothing when a name it looks at is longer
/// than 255 bytes.
pub fn dir_block(lens: &[usize], from: usize) -> Option<Block> {
    let mut used = 0;
    let mut i = from;
    let mut done = false;
    let mut bad = false;
    while i < lens.len() && !done {
        if lens[i] > MAX_NAME {
            bad = true;
            done = true;
        } else if used + DIRENT_SIZE + lens[i] > BLOCK {
            done = true;
        } else {
            used += DIRENT_SIZE + lens[i];
            i += 1;
        }
    }
    if bad {
        None
    } else {
        Some(Block {
            end: i,
            bytes: used,
        })
    }
}

#[cfg(test)]
mod tests;
