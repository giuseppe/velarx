// SPDX-License-Identifier: Apache-2.0
//! The bytes a build hashes to key a step that reads files: a COPY or an
//! ADD of files of a context, a stage or an image, and the source of a `RUN
//! --mount`.  Two such steps share a key only when these bytes are the same
//! (or the hash collides), so the encoding is decided here, once, and is
//! proved in Lean (tools/verify/copykey-core): it returns, and no two
//! different inputs give the same bytes.
//!
//! The bytes are those of [`encode_params`] for the [`Params`] of the step,
//! followed by those of [`encode_record`] for each [`Record`] of what it
//! sees, in the order of the walk.  Nothing else goes in: there is no image
//! digest or id among them, so an image that is built again with the same
//! files gives the same bytes.
//!
//! A record of a file has a digest of its content: that of each block of it
//! that is not all zeros, in order, what [`encode_block_head`] writes before
//! the bytes of the block.  A hole and a block of zeros are the same content,
//! and neither is hashed.
//!
//! Every value says where it ends: a number is of a fixed width (little
//! endian), a string of bytes and a list start with their length, a choice
//! starts with its tag.
//!
//! The code is plain loops over indexes, so that Aeneas can translate it: no
//! return or `?` in a loop, no closure, no iterator.

#[cfg(test)]
mod tests;

/// The owner of a node.
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// An extended attribute.
pub struct Xattr {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

/// What the step gives (or shows of) a file or a directory.
pub struct Attrs {
    /// The mode bits, without the type: the record says the type.
    pub mode: u32,
    /// `None`: the one the step gives what it creates.
    pub owner: Option<Owner>,
    pub xattrs: Vec<Xattr>,
}

/// One source of the step and where it goes.
pub struct Item {
    pub src: Vec<u8>,
    /// `src` is a name, not a pattern.
    pub literal: bool,
    pub dst: Vec<u8>,
    pub dest_dir: bool,
    /// `--parents`: the component of the source its path is kept from.
    pub pivot: Option<u64>,
}

/// A directory the destination image has on the way to a destination.
pub struct ParentDir {
    pub path: Vec<u8>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// The bits of the time.
    pub mtime: u64,
}

/// What the step says to do, whatever the files are.
pub struct Params {
    /// The sources are files of a stage or an image, not of a context.
    pub image: bool,
    /// ADD: archives are extracted.
    pub add: bool,
    /// The sources are mounted: a source that is a directory is seen with
    /// its own attributes.
    pub mounted: bool,
    pub chown: Option<Owner>,
    pub chmod: Option<u32>,
    pub items: Vec<Item>,
    pub parents: Vec<ParentDir>,
    /// The patterns of the `.containerignore`.
    pub ignore: Vec<Vec<u8>>,
    /// The patterns of `--exclude`.
    pub exclude: Vec<Vec<u8>>,
}

/// A node of what the step sees.
pub enum Record {
    /// An item: the number of paths its source matched, each of which
    /// follows.
    Source(u64),
    /// `--parents`: a directory on the way to a source, by the path it is
    /// made at.
    Parent(Vec<u8>, Attrs),
    /// A regular file: its name, what it is given, its size and the digest
    /// of its content.
    File(Vec<u8>, Attrs, u64, Vec<u8>),
    /// A hard link to the file of the record of that number (from 0).
    HardLink(Vec<u8>, u64),
    /// A symbolic link: its name, what it is given and its target.
    Symlink(Vec<u8>, Attrs, Vec<u8>),
    Fifo(Vec<u8>, Attrs),
    /// A directory, whose entries follow up to its [`Record::End`].  No
    /// attributes: the step takes none of this directory.  The flag: an
    /// ignore or exclude pattern leaves it out and something is taken back
    /// from it.
    Dir(Vec<u8>, Option<Attrs>, bool),
    /// The end of the entries of a directory.
    End,
    /// A device or a socket, which a mount shows: its name, what it is
    /// given (the mode with the bits of its type) and device number.
    Other(Vec<u8>, Attrs, u64),
}

fn put_le(out: &mut Vec<u8>, value: u64, width: usize) {
    let mut rest = value;
    let mut i = 0;
    while i < width {
        out.push((rest % 256) as u8);
        rest /= 256;
        i += 1;
    }
}

fn put_tag(out: &mut Vec<u8>, tag: u8) {
    out.push(tag);
}

fn put_bool(out: &mut Vec<u8>, b: bool) {
    if b {
        out.push(1);
    } else {
        out.push(0);
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    put_le(out, value as u64, 4);
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    put_le(out, value, 8);
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u64(out, bytes.len() as u64);
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        i += 1;
    }
}

fn put_opt_u32(out: &mut Vec<u8>, value: &Option<u32>) {
    match value {
        None => put_tag(out, 0),
        Some(v) => {
            put_tag(out, 1);
            put_u32(out, *v);
        }
    }
}

fn put_opt_u64(out: &mut Vec<u8>, value: &Option<u64>) {
    match value {
        None => put_tag(out, 0),
        Some(v) => {
            put_tag(out, 1);
            put_u64(out, *v);
        }
    }
}

fn put_owner(out: &mut Vec<u8>, owner: &Option<Owner>) {
    match owner {
        None => put_tag(out, 0),
        Some(o) => {
            put_tag(out, 1);
            put_u32(out, o.uid);
            put_u32(out, o.gid);
        }
    }
}

fn put_xattrs(out: &mut Vec<u8>, xattrs: &[Xattr]) {
    put_u64(out, xattrs.len() as u64);
    let mut i = 0;
    while i < xattrs.len() {
        put_bytes(out, &xattrs[i].name);
        put_bytes(out, &xattrs[i].value);
        i += 1;
    }
}

fn put_attrs(out: &mut Vec<u8>, attrs: &Attrs) {
    put_u32(out, attrs.mode);
    put_owner(out, &attrs.owner);
    put_xattrs(out, &attrs.xattrs);
}

fn put_opt_attrs(out: &mut Vec<u8>, attrs: &Option<Attrs>) {
    match attrs {
        None => put_tag(out, 0),
        Some(a) => {
            put_tag(out, 1);
            put_attrs(out, a);
        }
    }
}

fn put_items(out: &mut Vec<u8>, items: &[Item]) {
    put_u64(out, items.len() as u64);
    let mut i = 0;
    while i < items.len() {
        put_bytes(out, &items[i].src);
        put_bool(out, items[i].literal);
        put_bytes(out, &items[i].dst);
        put_bool(out, items[i].dest_dir);
        put_opt_u64(out, &items[i].pivot);
        i += 1;
    }
}

fn put_parents(out: &mut Vec<u8>, parents: &[ParentDir]) {
    put_u64(out, parents.len() as u64);
    let mut i = 0;
    while i < parents.len() {
        put_bytes(out, &parents[i].path);
        put_u32(out, parents[i].mode);
        put_u32(out, parents[i].uid);
        put_u32(out, parents[i].gid);
        put_u64(out, parents[i].mtime);
        i += 1;
    }
}

fn put_texts(out: &mut Vec<u8>, texts: &[Vec<u8>]) {
    put_u64(out, texts.len() as u64);
    let mut i = 0;
    while i < texts.len() {
        put_bytes(out, &texts[i]);
        i += 1;
    }
}

/// Append the bytes of `params` to `out`.
pub fn encode_params(params: &Params, out: &mut Vec<u8>) {
    put_bool(out, params.image);
    put_bool(out, params.add);
    put_bool(out, params.mounted);
    put_owner(out, &params.chown);
    put_opt_u32(out, &params.chmod);
    put_items(out, &params.items);
    put_parents(out, &params.parents);
    put_texts(out, &params.ignore);
    put_texts(out, &params.exclude);
}

/// Append to `out` what goes before the `len` bytes of the block of a
/// file's content that starts at `offset`.
pub fn encode_block_head(offset: u64, len: u64, out: &mut Vec<u8>) {
    put_u64(out, offset);
    put_u64(out, len);
}

/// Append the bytes of `record` to `out`.
pub fn encode_record(record: &Record, out: &mut Vec<u8>) {
    match record {
        Record::Source(found) => {
            put_tag(out, 0);
            put_u64(out, *found);
        }
        Record::Parent(name, attrs) => {
            put_tag(out, 1);
            put_bytes(out, name);
            put_attrs(out, attrs);
        }
        Record::File(name, attrs, size, content) => {
            put_tag(out, 2);
            put_bytes(out, name);
            put_attrs(out, attrs);
            put_u64(out, *size);
            put_bytes(out, content);
        }
        Record::HardLink(name, first) => {
            put_tag(out, 3);
            put_bytes(out, name);
            put_u64(out, *first);
        }
        Record::Symlink(name, attrs, target) => {
            put_tag(out, 4);
            put_bytes(out, name);
            put_attrs(out, attrs);
            put_bytes(out, target);
        }
        Record::Fifo(name, attrs) => {
            put_tag(out, 5);
            put_bytes(out, name);
            put_attrs(out, attrs);
        }
        Record::Dir(name, attrs, taken_back) => {
            put_tag(out, 6);
            put_bytes(out, name);
            put_opt_attrs(out, attrs);
            put_bool(out, *taken_back);
        }
        Record::End => put_tag(out, 7),
        Record::Other(name, attrs, rdev) => {
            put_tag(out, 8);
            put_bytes(out, name);
            put_attrs(out, attrs);
            put_u64(out, *rdev);
        }
    }
}
