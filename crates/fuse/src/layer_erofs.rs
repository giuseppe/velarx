// SPDX-License-Identifier: Apache-2.0
//! The EROFS image of one layer, made from its table of contents alone: what
//! the overlay of a container has as one of its lower layers, the kernel
//! mounting it as root, the FUSE file system of the monitor serving the same
//! bytes rootless.  Made at the pull, kept in the store, shared by every
//! image that has the layer.
//!
//! The image is reproducible: the same entries make the same bytes, whatever
//! their order, the host, the time or the files the store has, so its
//! fs-verity digest is the same everywhere.  It is the layer as an overlay
//! reads a lower layer: a whiteout (`.wh.name`) is a character device 0:0,
//! an opaque directory (`.wh..wh..opq`, or a directory the layer both
//! removes and makes) has `trusted.overlay.opaque`, a regular file with
//! content is a stub of metadata (`trusted.overlay.metacopy`, with the
//! fs-verity digest of the file) that redirects (`trusted.overlay.redirect`)
//! to the object of the store, `/ab/cdef...`, in the data-only layers.  A
//! directory the layer has files in but does not list is a plain one (0755,
//! root): it takes the place of the one below, as when the layer is
//! extracted.  So is its root when it has no `./` entry, which the image
//! says (`XATTR_UNLISTED`): the root of a container is that of the highest
//! layer that lists one.  The overlay's own
//! attributes and the SELinux labels of the entries are not kept.  A hard
//! link names a file of its layer: one to a file of a layer below is an
//! error (an image made with the layers below would depend on the image the
//! layer is pulled for, when it is the store's for every image that has the
//! layer).
//!
//! The format is EROFS with 4096 bytes blocks, extended inodes, the
//! attributes in the inodes, the directories and symbolic links inline where
//! they fit, and the stubs as a single chunk that is a hole.
//!
//! An image may hold files itself (`Inline`): a regular file of at most the
//! threshold of bytes (every one with -1) is not a stub but a file of the
//! image, its content in the block of its inode when it is under a block and
//! fits there, else in blocks of its own: one extent of the image, which
//! `write_layer_image` gives back.  With the threshold 0 the image is made
//! from the table alone, and it is the same bytes as without the
//! threshold.  The image is written in order, once, the content of the
//! files copied as it is reached.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use velarx_base::filename;
use velarx_erofs_core as erofs;
use velarx_overlay_core::{class, rdev, Class};
use velarx_storage::canonical::MAX_ENTRIES;
use velarx_storage::{FsVerityHashAlgorithm, TocEntry, TocEntryType};
use velarx_types::digest::Digest;

use erofs::{BLOCK, INODE_SIZE};
const SUPERBLOCK_OFFSET: usize = 1024;
const SUPERBLOCK_SIZE: usize = 128;
const MAGIC: u32 = 0xE0F5_E1E2;
const FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x4;
const LAYOUT_FLAT_PLAIN: u16 = 0;
const LAYOUT_FLAT_INLINE: u16 = 2;
const LAYOUT_CHUNK_BASED: u16 = 4;
/// One chunk of 2^(12 + 31) bytes: a file is one hole.
const CHUNK_FORMAT_SINGLE: u32 = 31;
const NULL_ADDR: u32 = u32::MAX;

const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_MARKER: &str = ".wh..wh..opq";

pub const XATTR_METACOPY: &str = "trusted.overlay.metacopy";
pub const XATTR_REDIRECT: &str = "trusted.overlay.redirect";
pub const XATTR_OPAQUE: &str = "trusted.overlay.opaque";
/// On the root of the image of a layer that has no `./` entry: its root is
/// there for its files only, and says nothing of the one below.  The overlay
/// ignores it.
pub(crate) const XATTR_UNLISTED: &str = "trusted.overlay.unlisted";

/// The names of the ACLs, which EROFS knows by their index alone.
const EXACT: [(&[u8], u8); 2] = [
    (b"system.posix_acl_access", 2),
    (b"system.posix_acl_default", 3),
];

/// The prefixes of the other attribute names EROFS knows, by index.
const PREFIXES: [(&[u8], u8); 4] = [
    (b"security.", 6),
    (b"trusted.", 4),
    (b"user.", 1),
    (b"lustre.", 5),
];

/// What a layer is, whatever the storage driver and whether its image is ever
/// kept: a property of its table of contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerIdentity {
    /// The fs-verity digest of its EROFS image, in the algorithm `alg` of the
    /// digests of the layer (what a sealed manifest states, push and the
    /// start check).
    pub erofs: String,
    /// The owners of its files, `[[uids], [gids]]` as JSON.
    pub owners: String,
}

/// The identity of the layer whose table of contents has `entries`: its
/// image is made in memory for the digest and dropped.
pub fn layer_identity(
    alg: velarx_types::digest::Algorithm,
    entries: &[TocEntry],
) -> Result<LayerIdentity, String> {
    layer_image(entries)?.identity(alg)
}

impl LayerImage {
    /// The identity of the layer of this image.
    pub fn identity(&self, alg: velarx_types::digest::Algorithm) -> Result<LayerIdentity, String> {
        Ok(LayerIdentity {
            erofs: velarx_storage::composefs_digest_of(alg, &self.image),
            owners: self.owners_json()?,
        })
    }

    /// The owners of the files, `[[uids], [gids]]` as JSON.
    pub fn owners_json(&self) -> Result<String, String> {
        serde_json::to_string(&self.owners).map_err(|e| e.to_string())
    }
}

/// The image of a layer and what is known of it with it.
pub struct LayerImage {
    pub image: Vec<u8>,
    /// The owners of its entries, sorted (uids, gids).
    pub owners: (Vec<u32>, Vec<u32>),
    /// Its regular files with content, by fs-verity digest
    /// (`erofs_tree::write_index`).
    pub index: Vec<u8>,
}

#[derive(Clone, Debug)]
enum Kind {
    Dir(BTreeMap<Vec<u8>, usize>),
    /// A regular file: a stub of the object of its digest, or, when the
    /// image `held`s it, its content.
    Reg {
        size: u64,
        digest: Option<Digest>,
        held: bool,
    },
    Symlink(Vec<u8>),
    Char(u32),
    Block(u32),
    Fifo,
}

#[derive(Clone, Debug)]
struct Node {
    kind: Kind,
    perm: u16,
    uid: u32,
    gid: u32,
    mtime: (u64, u32),
    xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Node {
    fn plain_dir() -> Self {
        Node {
            kind: Kind::Dir(BTreeMap::new()),
            perm: 0o755,
            uid: 0,
            gid: 0,
            mtime: (0, 0),
            xattrs: BTreeMap::new(),
        }
    }

    fn mode(&self) -> u16 {
        let fmt = match self.kind {
            Kind::Dir(_) => 0o040000,
            Kind::Reg { .. } => 0o100000,
            Kind::Symlink(_) => 0o120000,
            Kind::Char(_) => 0o020000,
            Kind::Block(_) => 0o060000,
            Kind::Fifo => 0o010000,
        };
        fmt | (self.perm & 0o7777)
    }

    fn file_type(&self) -> u8 {
        match self.kind {
            Kind::Reg { .. } => 1,
            Kind::Dir(_) => 2,
            Kind::Char(_) => 3,
            Kind::Block(_) => 4,
            Kind::Fifo => 5,
            Kind::Symlink(_) => 7,
        }
    }
}

pub(crate) fn components(path: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(format!("`{path}` goes up")),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// The `rdev` of a device entry: an error when its numbers do not fit.
fn device_of(e: &TocEntry) -> Result<u32, String> {
    let (major, minor) = (e.dev_major.unwrap_or(0), e.dev_minor.unwrap_or(0));
    rdev(major, minor).ok_or_else(|| {
        format!(
            "`{}`: the device {major}:{minor} is not one an image can have (a major below 4096 and a minor below 2^20)",
            e.name
        )
    })
}

/// What an entry may not have, for every reader of its layer: an attribute
/// with no name, a device that is not one.
fn judge(e: &TocEntry) -> Result<(), String> {
    if let Some(k) = e
        .xattrs
        .keys()
        .find(|k| matches!(class(k.as_bytes()), Class::Refused(_)))
    {
        return Err(format!(
            "`{}`: `{}` is not the name of an attribute",
            e.name,
            k.escape_debug()
        ));
    }
    if matches!(e.entry_type, TocEntryType::Char | TocEntryType::Block) {
        device_of(e)?;
    }
    Ok(())
}

/// The time of an inode: the seconds are the 64 bits of a signed number, as
/// the kernel reads them (so a time before 1970 is kept).
fn mtime_of(e: &TocEntry) -> (u64, u32) {
    let (secs, nsec) = e.mtime();
    (secs as u64, nsec)
}

fn digest_of(e: &TocEntry) -> Result<Digest, String> {
    e.fsverity
        .ok_or_else(|| format!("`{}` has no fs-verity digest", e.name))
}

/// The value of `trusted.overlay.metacopy` with the fs-verity digest the
/// overlay checks where it is mounted with `verity=` (struct ovl_metacopy:
/// version 0, the length of the rest, flags 0, the fs-verity algorithm, the
/// digest): 4 and 32 bytes for SHA-256, 4 and 64 for SHA-512.
pub fn metacopy(digest: &Digest) -> Vec<u8> {
    let raw = digest.raw();
    let algorithm = FsVerityHashAlgorithm::of(digest.alg()) as u8;
    let mut v = vec![0, (4 + raw.len()) as u8, 0, algorithm];
    v.extend_from_slice(raw);
    v
}

/// The value of `trusted.overlay.redirect` of a stub: the path of the file
/// in the data-only layer of the store (`ab/cdef...`, the digest named: 62
/// digits after the directory for SHA-256, 126 for SHA-512).
pub fn redirect(digest: &Digest) -> Vec<u8> {
    let hex = digest.hex();
    format!("/{}/{}", &hex[..2], &hex[2..]).into_bytes()
}

/// The tree of a layer: what its entries leave, as an overlay layer.
struct Tree {
    nodes: Vec<Node>,
}

const ROOT: usize = 0;

/// What the error of a hard link to a file the layer does not have before
/// the link says.
pub const LINK_BELOW: &str = "which the layer does not have before it";

/// The node an entry is.
fn node_of(e: &TocEntry, inline: &Inline) -> Result<Node, String> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut node = Node {
        kind: Kind::Fifo,
        perm: (e.mode & 0o7777) as u16,
        uid: e.uid,
        gid: e.gid,
        mtime: mtime_of(e),
        xattrs: BTreeMap::new(),
    };
    for (k, v) in &e.xattrs {
        if super::image_fs::hidden_xattr(k) {
            continue;
        }
        let value = b64
            .decode(v)
            .map_err(|_| format!("`{}`: the attribute {k} is not base64", e.name))?;
        node.xattrs.insert(k.as_bytes().to_vec(), value);
    }
    if let Some(acl) = node.xattrs.get(crate::acl::ACCESS.as_bytes()) {
        node.perm = crate::acl::mode_of(acl, node.perm);
    }
    node.kind = match e.entry_type {
        TocEntryType::Dir => Kind::Dir(BTreeMap::new()),
        TocEntryType::Reg if e.size == 0 => Kind::Reg {
            size: 0,
            digest: None,
            held: false,
        },
        TocEntryType::Reg => Kind::Reg {
            size: e.size,
            digest: Some(digest_of(e)?),
            held: velarx_types::holds_inline(inline.threshold, e.size),
        },
        TocEntryType::Symlink => match &e.link_name {
            Some(target) => Kind::Symlink(filename::to_bytes(target).into_owned()),
            None => return Err(format!("`{}` is a symlink with no target", e.name)),
        },
        TocEntryType::Char => Kind::Char(device_of(e)?),
        TocEntryType::Block => Kind::Block(device_of(e)?),
        TocEntryType::Fifo => Kind::Fifo,
        TocEntryType::Hardlink | TocEntryType::Chunk => {
            return Err(format!("`{}` is not a file of its own", e.name))
        }
    };
    Ok(node)
}

/// What the entries of a layer make, as an extraction of them in their
/// order: its paths and what each names, its whiteouts and its opaque
/// markers.
pub(crate) struct Resolved<'a> {
    entries: &'a [TocEntry],
    /// The paths: the root first, and every other one after its directory.
    pub paths: Vec<Path<'a>>,
    /// The whiteouts (`.wh.name`): the directory, the name it hides.
    pub whiteouts: BTreeSet<(usize, &'a str)>,
    /// The directories with an opaque marker.
    pub opaque: BTreeSet<usize>,
}

/// A path of a layer.
pub(crate) struct Path<'a> {
    /// The directory it is in (the root is in itself), and its name there.
    pub parent: usize,
    pub name: &'a str,
    /// The entry it names (the one of the file for every name of a hard
    /// link), none for a directory the layer does not list.
    pub entry: Option<usize>,
    children: BTreeMap<&'a str, usize>,
}

/// Walk the entries in their order.  An entry replaces what its path names
/// (a directory merges with a directory, and keeps what is in it); a hard
/// link names the file its target is at that point; a directory that
/// becomes another type, or a path with a parent that is not a directory,
/// is an error.  A whiteout or an opaque marker is collected: the
/// order of the archive says nothing of them.  A layer has at most as many
/// paths, the root aside, as a pull takes entries: the directories it does
/// not list count, as each is a directory of its image.
pub(crate) fn resolve_entries(entries: &[TocEntry]) -> Result<Resolved<'_>, String> {
    let mut r = Resolved {
        entries,
        paths: vec![Path {
            parent: 0,
            name: "",
            entry: None,
            children: BTreeMap::new(),
        }],
        whiteouts: BTreeSet::new(),
        opaque: BTreeSet::new(),
    };
    for (i, e) in entries.iter().enumerate() {
        if e.entry_type == TocEntryType::Chunk {
            continue;
        }
        let parts = components(&e.name)?;
        match parts.split_last() {
            // (the overlay never reads the attribute on the root of a lower
            // layer: a marker in the root hides nothing, and the root has
            // none)
            Some((&OPAQUE_MARKER, [])) => {}
            Some((&OPAQUE_MARKER, dir)) => {
                let d = r.dir(dir)?;
                r.opaque.insert(d);
            }
            Some((last, dir)) if last.starts_with(WHITEOUT_PREFIX) => {
                // (`.wh.`, `.wh..` and `.wh...` hide nothing, as in the
                // merged views: an entry of no name, `.` or `..` would be
                // one of the directory itself)
                let hidden = &last[WHITEOUT_PREFIX.len()..];
                if !matches!(hidden, "" | "." | "..") {
                    let d = r.dir(dir)?;
                    r.whiteouts.insert((d, hidden));
                }
            }
            _ => {
                judge(e)?;
                r.put(i, &parts)?
            }
        }
        if r.paths.len() - 1 > MAX_ENTRIES {
            return Err(format!("the layer has more than {MAX_ENTRIES} paths"));
        }
    }
    Ok(r)
}

impl<'a> Resolved<'a> {
    fn is_dir(&self, entry: Option<usize>) -> bool {
        entry.is_none_or(|i| self.entries[i].entry_type == TocEntryType::Dir)
    }

    /// The path `parts`, if the layer has it now.
    fn find(&self, parts: &[&str]) -> Option<usize> {
        parts
            .iter()
            .try_fold(0, |p, c| self.paths[p].children.get(c).copied())
    }

    fn add(&mut self, parent: usize, name: &'a str, entry: Option<usize>) -> usize {
        let p = self.paths.len();
        self.paths.push(Path {
            parent,
            name,
            entry,
            children: BTreeMap::new(),
        });
        self.paths[parent].children.insert(name, p);
        p
    }

    /// The directory `parts`, and its parents, plain where the layer does
    /// not list them.
    fn dir(&mut self, parts: &[&'a str]) -> Result<usize, String> {
        let mut p = 0;
        for (k, c) in parts.iter().enumerate() {
            p = match self.paths[p].children.get(c) {
                Some(&d) if self.is_dir(self.paths[d].entry) => d,
                Some(_) => {
                    return Err(format!("`{}` is not a directory", parts[..=k].join("/")));
                }
                None => self.add(p, c, None),
            };
        }
        Ok(p)
    }

    fn put(&mut self, i: usize, parts: &[&'a str]) -> Result<(), String> {
        let entries = self.entries;
        let e = &entries[i];
        let entry = if e.entry_type == TocEntryType::Hardlink {
            let target = e
                .link_name
                .as_deref()
                .ok_or_else(|| format!("`{}`: a hard link without a target", e.name))?;
            let at = self
                .find(&components(target)?)
                .ok_or_else(|| format!("`{}`: a hard link to `{target}`, {LINK_BELOW}", e.name))?;
            let entry = self.paths[at].entry;
            if self.is_dir(entry) {
                return Err(format!("`{}`: a hard link to a directory", e.name));
            }
            entry
        } else {
            Some(i)
        };
        let at = match parts.split_last() {
            None => 0,
            Some((last, dir)) => {
                let d = self.dir(dir)?;
                match self.paths[d].children.get(last) {
                    Some(&at) => at,
                    None => {
                        self.add(d, last, entry);
                        return Ok(());
                    }
                }
            }
        };
        if self.is_dir(self.paths[at].entry) && !self.is_dir(entry) {
            return Err(format!("`{}` turns a directory into another type", e.name));
        }
        self.paths[at].entry = entry;
        Ok(())
    }
}

impl Tree {
    fn build(entries: &[TocEntry], inline: &Inline) -> Result<Self, String> {
        let layer = resolve_entries(entries)?;
        let mut tree = Tree { nodes: Vec::new() };
        // (the node of each path, the root first: a file with several names
        // is one node)
        let mut node: Vec<usize> = Vec::with_capacity(layer.paths.len());
        let mut made: HashMap<usize, usize> = HashMap::new();
        for (p, path) in layer.paths.iter().enumerate() {
            let n = match path.entry {
                None => tree.push(Node::plain_dir()),
                Some(i) => match made.get(&i) {
                    Some(&n) => n,
                    None => {
                        let n = tree.push(node_of(&entries[i], inline)?);
                        made.insert(i, n);
                        n
                    }
                },
            };
            if p != ROOT {
                tree.link(node[path.parent], path.name, n)?;
            }
            node.push(n);
        }
        for (dir, name) in layer.whiteouts {
            let parent = node[dir];
            match tree.child(parent, &filename::to_bytes(name)) {
                // a directory of the layer that it removed first: it does
                // not merge with the one below
                Some(c) if matches!(tree.nodes[c].kind, Kind::Dir(_)) => {
                    tree.nodes[c]
                        .xattrs
                        .insert(XATTR_OPAQUE.as_bytes().to_vec(), b"y".to_vec());
                }
                // (an entry of the layer with the name stays: the order of
                // the archive says nothing)
                Some(_) => {}
                None => {
                    let idx = tree.push(Node {
                        kind: Kind::Char(0),
                        perm: 0,
                        ..Node::plain_dir()
                    });
                    tree.link(parent, name, idx)?;
                }
            }
        }
        if layer.paths[ROOT].entry.is_none() {
            tree.nodes[ROOT]
                .xattrs
                .insert(XATTR_UNLISTED.as_bytes().to_vec(), b"y".to_vec());
        }
        for dir in layer.opaque {
            tree.nodes[node[dir]]
                .xattrs
                .insert(XATTR_OPAQUE.as_bytes().to_vec(), b"y".to_vec());
        }
        Ok(tree)
    }

    fn push(&mut self, node: Node) -> usize {
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    fn child(&self, dir: usize, name: &[u8]) -> Option<usize> {
        match &self.nodes[dir].kind {
            Kind::Dir(c) => c.get(name).copied(),
            _ => None,
        }
    }

    fn link(&mut self, dir: usize, name: &str, node: usize) -> Result<(), String> {
        let bytes = filename::to_bytes(name);
        if bytes.len() > 255 {
            return Err(format!(
                "the name `{}` is longer than 255 bytes",
                filename::shown(name)
            ));
        }
        // (the name of an entry ends at its first NUL for who reads it)
        if !filename::valid(name) {
            return Err(format!("the name `{}` has a NUL", name.escape_debug()));
        }
        let Kind::Dir(children) = &mut self.nodes[dir].kind else {
            return Err(format!("the parent of `{name}` is not a directory"));
        };
        children.insert(bytes.into_owned(), node);
        Ok(())
    }

    fn owners(&self) -> (Vec<u32>, Vec<u32>) {
        let uids: BTreeSet<u32> = self.nodes.iter().map(|n| n.uid).collect();
        let gids: BTreeSet<u32> = self.nodes.iter().map(|n| n.gid).collect();
        (uids.into_iter().collect(), gids.into_iter().collect())
    }
}

/// Where the parts of an inode go.
struct Placed {
    /// The order of the inode, from the root: its nid comes from `offset`.
    offset: usize,
    layout: u16,
    /// The bytes after the inode and its attributes.
    inline: usize,
    /// The data in blocks of their own.
    blocks: usize,
    blkaddr: u32,
    size: u64,
}

/// The layout and the numbers of an inode, from its shape.
fn shape_layout(s: erofs::Shape) -> (u16, u64, usize, usize) {
    let layout = if s.inline {
        LAYOUT_FLAT_INLINE
    } else {
        LAYOUT_FLAT_PLAIN
    };
    (layout, s.size, s.tail, s.blocks)
}

/// The entries of a directory, `.` and `..` with them, sorted by name.
fn dir_names(node: &Node) -> Vec<(Vec<u8>, Option<usize>)> {
    let Kind::Dir(children) = &node.kind else {
        return Vec::new();
    };
    let mut all: Vec<(Vec<u8>, Option<usize>)> = children
        .iter()
        .map(|(n, &c)| (n.clone(), Some(c)))
        .chain([(b".".to_vec(), None), (b"..".to_vec(), None)])
        .collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all
}

/// A block of the entries of a directory: which entries, and the bytes
/// they take.
struct DirBlock {
    range: std::ops::Range<usize>,
    bytes: usize,
}

/// The entries of a directory in blocks: as many as fit in each.
fn dir_blocks(names: &[(Vec<u8>, Option<usize>)]) -> Result<Vec<DirBlock>, String> {
    let lens: Vec<usize> = names.iter().map(|(n, _)| n.len()).collect();
    let mut out = Vec::new();
    let mut start = 0;
    loop {
        let block = erofs::dir_block(&lens, start)
            .ok_or_else(|| "the name of an entry is longer than 255 bytes".to_string())?;
        out.push(DirBlock {
            range: start..block.end,
            bytes: block.bytes,
        });
        start = block.end;
        if start >= lens.len() {
            return Ok(out);
        }
    }
}

/// The index of an attribute name and the rest of it that the record
/// keeps: nothing for the name of an ACL, and a name of at least one byte
/// after any other prefix, as a name of length 0 is read as the ACL of
/// that index.
fn split_name(name: &[u8]) -> Result<(&[u8], u8), String> {
    if let Some((_, i)) = EXACT.iter().find(|(n, _)| name == *n) {
        return Ok((&[], *i));
    }
    match PREFIXES.iter().find(|(p, _)| name.starts_with(p)) {
        Some((p, _)) if name.len() == p.len() => Err(format!(
            "the attribute name {} has nothing after its prefix",
            name.escape_ascii()
        )),
        Some((p, i)) => Ok((&name[p.len()..], *i)),
        None => Ok((name, 0)),
    }
}

/// The attributes of the inode of `node`, as its record has them: those of
/// its entry and, for a stub, the overlay ones that name its object (made
/// here, not kept in the tree for each stub).
fn xattrs_of(node: &Node) -> Result<Vec<u8>, String> {
    let mut all: BTreeMap<&[u8], &[u8]> = node
        .xattrs
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let stub = match &node.kind {
        Kind::Reg {
            digest: Some(d),
            held: false,
            ..
        } => Some((metacopy(d), redirect(d))),
        _ => None,
    };
    if let Some((m, r)) = &stub {
        all.insert(XATTR_METACOPY.as_bytes(), m);
        all.insert(XATTR_REDIRECT.as_bytes(), r);
    }
    xattr_body(&all)
}

fn xattr_body(xattrs: &BTreeMap<&[u8], &[u8]>) -> Result<Vec<u8>, String> {
    if xattrs.is_empty() {
        return Ok(Vec::new());
    }
    // the header: no name filter, no shared attribute
    let mut out = vec![0u8; erofs::XATTR_HEADER];
    for (name, value) in xattrs {
        let (suffix, index) = split_name(name)?;
        let len = erofs::xattr_entry_len(suffix.len(), value.len()).ok_or_else(|| {
            format!(
                "the attribute {} has a name or a value too long",
                name.escape_ascii()
            )
        })?;
        let at = out.len();
        out.resize(at + len, 0);
        out[at] = suffix.len() as u8;
        out[at + 1] = index;
        out[at + 2..at + 4].copy_from_slice(&(value.len() as u16).to_le_bytes());
        let name_at = at + erofs::XATTR_ENTRY_HEADER;
        out[name_at..name_at + suffix.len()].copy_from_slice(suffix);
        let value_at = name_at + suffix.len();
        out[value_at..value_at + value.len()].copy_from_slice(value);
    }
    Ok(out)
}

/// Which regular files an image holds itself, and where their content is
/// read from while it is written.
pub struct Inline<'a> {
    /// The files held, as `velarx_types::holds_inline` says: `-1` every
    /// regular file with content; `0` none (the image of a layer is its
    /// table of contents alone); `N` the files of at most `N` bytes.
    pub threshold: i64,
    /// The content of the file with this fs-verity digest: asked for the
    /// files the image holds only.
    pub open: &'a (dyn Fn(&Digest) -> std::io::Result<std::fs::File> + Sync),
}

fn no_files(_: &Digest) -> std::io::Result<std::fs::File> {
    Err(std::io::ErrorKind::NotFound.into())
}

impl Inline<'static> {
    /// Nothing held: the image is made from the table alone.
    pub const NONE: Inline<'static> = Inline {
        threshold: 0,
        open: &no_files,
    };
}

/// A file the image holds: its content is `size` bytes at `offset` of the
/// image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extent {
    pub digest: Digest,
    pub offset: u64,
    pub size: u64,
}

/// What is known of an image that has been written.
pub struct Written {
    /// The owners of its entries, sorted (uids, gids).
    pub owners: (Vec<u32>, Vec<u32>),
    /// Its stubs, by fs-verity digest (`erofs_tree::write_index`).
    pub index: Vec<u8>,
    /// The files it holds, one extent per digest (the first in the image),
    /// sorted by digest.
    pub extents: Vec<Extent>,
}

/// The sink of an image: what is written, in order, with the zeros between.
struct Sink<W> {
    out: W,
    pos: usize,
}

impl<W: Write> Write for Sink<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(bytes)?;
        self.pos += n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

impl<W: Write> Sink<W> {
    /// Zeros up to `at`, which is not behind.
    fn pad_to(&mut self, at: usize) -> Result<(), String> {
        const ZEROS: [u8; BLOCK] = [0; BLOCK];
        while self.pos < at {
            let n = (at - self.pos).min(BLOCK);
            self.write_all(&ZEROS[..n]).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn put(&mut self, at: usize, bytes: &[u8]) -> Result<(), String> {
        self.pad_to(at)?;
        self.write_all(bytes).map_err(|e| e.to_string())
    }

    /// The `size` bytes of the file `digest`, as `inline` gives it.
    fn copy(&mut self, inline: &Inline, digest: &Digest, size: u64) -> Result<(), String> {
        let file = (inline.open)(digest).map_err(|e| format!("the file {digest}: {e}"))?;
        let copied = std::io::copy(&mut file.take(size), self)
            .map_err(|e| format!("the file {digest}: {e}"))?;
        match copied == size {
            true => Ok(()),
            false => Err(format!(
                "the file {digest} has {copied} bytes, its table says {size}"
            )),
        }
    }
}

/// The entries of a directory in one of its blocks, as the image has them:
/// the headers, then the names.
fn dir_block(names: &[(Vec<u8>, Option<usize>)], nids: &[(u64, u8)], block: &DirBlock) -> Vec<u8> {
    let mut out = vec![0u8; block.bytes];
    let mut name_at = erofs::DIRENT_SIZE * block.range.len();
    for (k, j) in block.range.clone().enumerate() {
        let d = erofs::DIRENT_SIZE * k;
        out[d..d + 8].copy_from_slice(&nids[j].0.to_le_bytes());
        out[d + 8..d + 10].copy_from_slice(&(name_at as u16).to_le_bytes());
        out[d + 10] = nids[j].1;
        let name = &names[j].0;
        out[name_at..name_at + name.len()].copy_from_slice(name);
        name_at += name.len();
    }
    out
}

/// The image of the layer whose table of contents has `entries`, made from
/// the table alone (`Inline::NONE`), in memory.
pub fn layer_image(entries: &[TocEntry]) -> Result<LayerImage, String> {
    let mut image = Vec::new();
    let written = write_layer_image(entries, &Inline::NONE, &mut image)?;
    Ok(LayerImage {
        image,
        owners: written.owners,
        index: written.index,
    })
}

/// Write the image of the layer whose table of contents has `entries` to
/// `out`, in order and once: what the memory holds is the tree of the layer
/// and a block at a time, never the content of the files, which is copied
/// from `inline.open` as it is reached.  A file the image holds has no
/// overlay attributes and no stub: its content is the one of its inode, in
/// the inode's block when it is under a block and fits there, else in whole
/// blocks of its own, so each is one extent (`Written::extents`).  `out`
/// is given small pieces: a file wants a `BufWriter`.
pub fn write_layer_image(
    entries: &[TocEntry],
    inline: &Inline,
    out: impl Write,
) -> Result<Written, String> {
    let tree = Tree::build(entries, inline)?;
    let owners = tree.owners();
    let mut index = Vec::new();
    // the inodes in the order they are reached from the root, a directory's
    // entries by name; a node with several names once
    let mut order: Vec<usize> = Vec::new();
    let mut seen = vec![false; tree.nodes.len()];
    let mut parent = vec![ROOT; tree.nodes.len()];
    let mut nlink = vec![0u32; tree.nodes.len()];
    let mut queue = std::collections::VecDeque::from([ROOT]);
    seen[ROOT] = true;
    nlink[ROOT] = 2;
    while let Some(n) = queue.pop_front() {
        order.push(n);
        if let Kind::Dir(children) = &tree.nodes[n].kind {
            for &c in children.values() {
                if matches!(tree.nodes[c].kind, Kind::Dir(_)) {
                    nlink[n] += 1;
                    nlink[c] = 2;
                    parent[c] = n;
                } else {
                    nlink[c] += 1;
                }
                if !seen[c] {
                    seen[c] = true;
                    queue.push_back(c);
                }
            }
        }
    }
    // the size of each record (inode, attributes, inline data), and where
    // it goes: a record that fits in a block is not cut by its end
    let mut placed: Vec<Option<Placed>> = (0..tree.nodes.len()).map(|_| None).collect();
    // (made once: the layout needs their sizes, the records their bytes)
    let mut attributes: Vec<Vec<u8>> = vec![Vec::new(); tree.nodes.len()];
    let mut cursor = SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE;
    let mut chunked = false;
    let too_big = || "the image is too big".to_string();
    for &n in &order {
        let node = &tree.nodes[n];
        attributes[n] = xattrs_of(node)?;
        let xattrs = attributes[n].len();
        let (layout, size, tail, blocks) = match &node.kind {
            Kind::Dir(_) => {
                let split = dir_blocks(&dir_names(node))?;
                let last = split.last().map_or(0, |b| b.bytes);
                shape_layout(erofs::dir_shape(split.len(), last, xattrs).ok_or_else(too_big)?)
            }
            Kind::Symlink(target) => shape_layout(
                erofs::symlink_shape(target.len(), xattrs)
                    .ok_or("a symbolic link longer than a block")?,
            ),
            Kind::Reg {
                size, held: true, ..
            } => shape_layout(erofs::file_shape(*size, xattrs).ok_or_else(too_big)?),
            Kind::Reg {
                size,
                digest: Some(d),
                held: false,
            } => {
                chunked = true;
                if index
                    .first()
                    .is_some_and(|(first, _): &(Digest, u64)| first.alg() != d.alg())
                {
                    return Err(
                        "the layer has files with fs-verity digests of two algorithms".into(),
                    );
                }
                index.push((*d, *size));
                (LAYOUT_CHUNK_BASED, *size, 4, 0)
            }
            _ => (LAYOUT_FLAT_PLAIN, 0, 0, 0),
        };
        let record = INODE_SIZE
            .checked_add(xattrs)
            .and_then(|r| r.checked_add(tail))
            .ok_or_else(too_big)?;
        let spot = erofs::place(cursor, record).ok_or_else(too_big)?;
        placed[n] = Some(Placed {
            offset: spot.offset,
            layout,
            inline: tail,
            blocks,
            blkaddr: 0,
            size,
        });
        cursor = spot.end;
    }
    // the blocks of data after the inodes
    let mut block = erofs::first_data_block(cursor);
    for &n in &order {
        let p = placed[n].as_mut().unwrap();
        let run = erofs::give_blocks(block, p.blocks).ok_or_else(too_big)?;
        p.blkaddr = run.blkaddr;
        block = run.next;
    }
    let size = erofs::image_size(block).ok_or_else(too_big)?;
    let (total_blocks, total_bytes) = (size.blocks, size.bytes);
    let nid = |n: usize| erofs::nid_of(placed[n].as_ref().unwrap().offset);
    let root_nid = erofs::root_nid(placed[ROOT].as_ref().unwrap().offset)
        .ok_or_else(|| "the root is too far".to_string())?;
    let mut out = Sink { out, pos: 0 };
    let mut sb = [0u8; SUPERBLOCK_SIZE];
    sb[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    sb[12] = 12; // blkszbits
    sb[14..16].copy_from_slice(&root_nid.to_le_bytes());
    sb[16..24].copy_from_slice(&(order.len() as u64).to_le_bytes());
    sb[36..40].copy_from_slice(&total_blocks.to_le_bytes());
    let incompat = if chunked {
        FEATURE_INCOMPAT_CHUNKED_FILE
    } else {
        0
    };
    sb[80..84].copy_from_slice(&incompat.to_le_bytes());
    out.put(SUPERBLOCK_OFFSET, &sb)?;
    // the entries of the directory `n`: the names and what each is
    let entries_of = |n: usize| {
        let names = dir_names(&tree.nodes[n]);
        let split = dir_blocks(&names)?;
        let nids: Vec<(u64, u8)> = names
            .iter()
            .map(|(name, c)| match (name.as_slice(), c) {
                (_, Some(c)) => (nid(*c), tree.nodes[*c].file_type()),
                (b".", None) => (nid(n), 2),
                _ => (nid(parent[n]), 2),
            })
            .collect();
        Ok::<_, String>((names, nids, split))
    };
    let mut extents: Vec<Extent> = Vec::new();
    let mut extent = |digest: &Digest, offset: usize, size: u64| {
        extents.push(Extent {
            digest: *digest,
            offset: offset as u64,
            size,
        })
    };
    for (ino, &n) in order.iter().enumerate() {
        let node = &tree.nodes[n];
        let p = placed[n].as_ref().unwrap();
        let u: u32 = match &node.kind {
            Kind::Char(d) | Kind::Block(d) => *d,
            Kind::Reg {
                digest: Some(_),
                held: false,
                ..
            } => CHUNK_FORMAT_SINGLE,
            _ => p.blkaddr,
        };
        let xattrs = std::mem::take(&mut attributes[n]);
        let icount: u16 = if xattrs.is_empty() {
            0
        } else {
            erofs::xattr_icount(xattrs.len()).ok_or("too many attributes")?
        };
        let mut h = [0u8; INODE_SIZE];
        h[0..2].copy_from_slice(&(1 | (p.layout << 1)).to_le_bytes());
        h[2..4].copy_from_slice(&icount.to_le_bytes());
        h[4..6].copy_from_slice(&node.mode().to_le_bytes());
        h[8..16].copy_from_slice(&p.size.to_le_bytes());
        h[16..20].copy_from_slice(&u.to_le_bytes());
        h[20..24].copy_from_slice(&(ino as u32 + 1).to_le_bytes());
        h[24..28].copy_from_slice(&node.uid.to_le_bytes());
        h[28..32].copy_from_slice(&node.gid.to_le_bytes());
        h[32..40].copy_from_slice(&node.mtime.0.to_le_bytes());
        h[40..44].copy_from_slice(&node.mtime.1.to_le_bytes());
        h[44..48].copy_from_slice(&nlink[n].to_le_bytes());
        out.put(p.offset, &h)?;
        out.put(p.offset + INODE_SIZE, &xattrs)?;
        match &node.kind {
            Kind::Dir(_) if p.inline > 0 => {
                let (names, nids, split) = entries_of(n)?;
                let last = split.last().unwrap();
                out.write_all(&dir_block(&names, &nids, last))
                    .map_err(|e| e.to_string())?;
            }
            Kind::Symlink(target) if p.inline > 0 => {
                out.write_all(target).map_err(|e| e.to_string())?;
            }
            Kind::Reg {
                digest: Some(_),
                held: false,
                ..
            } => out
                .write_all(&NULL_ADDR.to_le_bytes())
                .map_err(|e| e.to_string())?,
            Kind::Reg {
                size,
                digest: Some(d),
                held: true,
            } if p.inline > 0 => {
                extent(d, out.pos, *size);
                out.copy(inline, d, *size)?;
            }
            _ => {}
        }
    }
    // the blocks of data after the inodes, in the order of their addresses
    for &n in &order {
        let node = &tree.nodes[n];
        let p = placed[n].as_ref().unwrap();
        if p.blocks == 0 {
            continue;
        }
        out.pad_to(p.blkaddr as usize * BLOCK)?;
        match &node.kind {
            Kind::Dir(_) => {
                let (names, nids, split) = entries_of(n)?;
                for block in &split[..p.blocks] {
                    out.write_all(&dir_block(&names, &nids, block))
                        .map_err(|e| e.to_string())?;
                    out.pad_to(out.pos.next_multiple_of(BLOCK))?;
                }
            }
            Kind::Symlink(target) => {
                out.write_all(target).map_err(|e| e.to_string())?;
            }
            Kind::Reg {
                size,
                digest: Some(d),
                ..
            } => {
                extent(d, out.pos, *size);
                out.copy(inline, d, *size)?;
            }
            _ => {}
        }
        out.pad_to(out.pos.next_multiple_of(BLOCK))?;
    }
    out.pad_to(total_bytes)?;
    out.flush().map_err(|e| e.to_string())?;
    // (a layer has the digests of one algorithm: the one of its index)
    let alg = index
        .first()
        .map_or(velarx_types::digest::Algorithm::Sha256, |(d, _)| d.alg());
    index.sort_unstable();
    index.dedup_by(|b, a| a.0 == b.0);
    extents.sort_unstable_by_key(|e| (e.digest, e.offset));
    extents.dedup_by_key(|e| e.digest);
    Ok(Written {
        owners,
        index: super::erofs_tree::write_index(alg, index.into_iter().map(|(d, size)| (d, size, 0))),
        extents,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn entry(name: &str, t: TocEntryType) -> TocEntry {
        let mut e = crate::dir_entry(name);
        e.entry_type = t;
        e.mode = if t == TocEntryType::Dir { 0o755 } else { 0o644 };
        e.mod_time = Some("2024-01-02T03:04:05.25+00:00".into());
        e
    }

    fn device(name: &str, char: bool, major: u32, minor: u32) -> TocEntry {
        let t = if char {
            TocEntryType::Char
        } else {
            TocEntryType::Block
        };
        let mut d = entry(name, t);
        (d.dev_major, d.dev_minor) = (Some(major), Some(minor));
        d
    }

    /// The `rdev` of the node of `path` in an image.
    fn rdev_in(image: &[u8], path: &str) -> String {
        let l = listing(image);
        let l = l
            .iter()
            .find(|l| l.starts_with(&format!("{path} ")))
            .unwrap();
        l.split(' ').nth(6).unwrap().to_string()
    }

    /// A device the numbers of which do not fit the image is an error that
    /// names the entry: it is not made into another device or into a
    /// whiteout.  The numbers at the edge that fit are kept.
    /// A layer says whether it has a `./`.
    #[test]
    fn test_the_image_says_an_unlisted_root() {
        use crate::erofs_tree::Layer;
        let lists = |entries: &[TocEntry]| {
            Layer::open(Box::new(layer_image(entries).unwrap().image))
                .unwrap()
                .lists_root()
        };
        let root = TocEntry::new("./".to_string(), TocEntryType::Dir);
        let file = TocEntry::new("f".to_string(), TocEntryType::Fifo);
        assert!(!lists(&[]));
        assert!(!lists(std::slice::from_ref(&file)));
        assert!(lists(&[root, file]));
    }

    /// A file with an access ACL has the mode that goes with it.
    #[test]
    fn test_a_file_with_an_acl_has_its_mode() {
        use crate::erofs_tree::Layer;
        use base64::Engine;
        let mut file = TocEntry::new("f".to_string(), TocEntryType::Fifo);
        file.mode = 0o600;
        let mut acl = vec![2, 0, 0, 0];
        for (tag, perm) in [(1u8, 6u8), (4, 0), (16, 4), (32, 0)] {
            acl.extend([tag, 0, perm, 0, 0, 0, 0, 0]);
        }
        file.xattrs.insert(
            "system.posix_acl_access".into(),
            base64::engine::general_purpose::STANDARD.encode(acl),
        );
        let layer = Layer::open(Box::new(layer_image(&[file]).unwrap().image)).unwrap();
        let f = layer.lookup(layer.root(), b"f").unwrap();
        assert_eq!(layer.mode(f).unwrap() & 0o7777, 0o640);
    }

    #[test]
    fn a_device_that_does_not_fit_is_refused() {
        for (major, minor) in [(4096, 0), (0, 1 << 20), (8192, 5), (1 << 20, 1 << 20)] {
            let e = layer_image(&[device("dev/x", true, major, minor)])
                .err()
                .unwrap();
            assert!(
                e.contains("`dev/x`") && e.contains(&format!("{major}:{minor}")),
                "{e}"
            );
        }
        let e = layer_image(&[device("dev/b", false, 4096, 0)])
            .err()
            .unwrap();
        assert!(e.contains("`dev/b`"), "{e}");
        let image = layer_image(&[
            device("a", false, 0, 0),
            device("b", true, 4095, (1 << 20) - 1),
            device("c", true, 1, 3),
        ])
        .unwrap()
        .image;
        assert_eq!(rdev_in(&image, "/a"), "0");
        assert_eq!(rdev_in(&image, "/b"), u32::MAX.to_string());
        assert_eq!(rdev_in(&image, "/c"), "259");
    }

    /// The merged view of the layers refuses what the image refuses, so
    /// that a device is the same in both.
    #[test]
    fn the_merged_view_refuses_the_device_of_no_image() {
        let low = file("x", 1, 3);
        let e = crate::merged::MergedTree::build_entries(&[
            std::slice::from_ref(&low),
            &[device("x", true, 4096, 0)],
        ])
        .err()
        .unwrap();
        assert!(e.contains("layer 1") && e.contains("`x`"), "{e}");
        let wh = entry(".wh.x", TocEntryType::Reg);
        let m = crate::merged::MergedTree::build_entries(&[&[low], &[wh]]).unwrap();
        assert_eq!(m.lookup(crate::merged::ROOT, "x"), None);
    }

    /// A character device 0:0 in a layer is a whiteout, in the image (the
    /// node of the number 0 that the overlay reads so) and in the merged
    /// view (it hides the file below it), like a `.wh.` name.
    #[test]
    fn a_character_device_0_0_is_a_whiteout_in_the_image_and_the_view() {
        let low = file("x", 1, 3);
        let wh = device("x", true, 0, 0);
        let image = layer_image(std::slice::from_ref(&wh)).unwrap().image;
        assert_eq!(rdev_in(&image, "/x"), "0");
        let l = listing(&image);
        let l = l.iter().find(|l| l.starts_with("/x ")).unwrap();
        assert!(l.split(' ').nth(1).unwrap().starts_with("20"), "{l}");
        let m = crate::merged::MergedTree::build_entries(&[&[low], &[wh]]).unwrap();
        assert_eq!(m.lookup(crate::merged::ROOT, "x"), None);
    }

    /// The record of an attribute keeps what follows its prefix, and a
    /// name of length 0 only for the two ACLs, which are exact names: a
    /// longer name that begins with one is kept whole, and a prefix with
    /// nothing after it is an error.
    #[test]
    fn an_attribute_name_is_never_written_empty_but_for_an_acl() {
        let split = |n: &str| split_name(n.as_bytes()).map(|(s, i)| (s.to_vec(), i));
        assert_eq!(split("system.posix_acl_access"), Ok((vec![], 2)));
        assert_eq!(split("system.posix_acl_default"), Ok((vec![], 3)));
        assert_eq!(
            split("system.posix_acl_accessX"),
            Ok((b"system.posix_acl_accessX".to_vec(), 0))
        );
        assert_eq!(
            split("system.posix_acl_default.x"),
            Ok((b"system.posix_acl_default.x".to_vec(), 0))
        );
        assert_eq!(split("user.a"), Ok((b"a".to_vec(), 1)));
        assert_eq!(split("trusted.a"), Ok((b"a".to_vec(), 4)));
        assert_eq!(split("lustre.a"), Ok((b"a".to_vec(), 5)));
        assert_eq!(split("security.a"), Ok((b"a".to_vec(), 6)));
        assert_eq!(split("other.a"), Ok((b"other.a".to_vec(), 0)));
        for n in ["user.", "trusted.", "security.", "lustre."] {
            let e = split(n).unwrap_err();
            assert!(e.contains(n) && e.contains("nothing after"), "{e}");
        }
        let x = BTreeMap::from([(&b"lustre."[..], &b"v"[..])]);
        assert!(xattr_body(&x).is_err());
    }

    /// The attributes an image keeps are the plain ones: those of the
    /// overlay, in any namespace and nested, and the label of the engine
    /// are not, and a name that is only a namespace is an error.
    #[test]
    fn the_attributes_of_the_overlay_do_not_reach_the_image() {
        let attrs = |name: &str| {
            let mut f = file("f", 1, 3);
            f.xattrs.insert(name.into(), "eQ==".into());
            let image = layer_image(&[f])?.image;
            let l = listing(&image);
            let l = l.iter().find(|l| l.starts_with("/f ")).unwrap().clone();
            Ok::<_, String>(l.contains(&format!("{name}=y")))
        };
        for name in [
            "trusted.overlay.redirect",
            "trusted.overlay.metacopy",
            "trusted.overlay.overlay.opaque",
            "user.overlay.redirect",
            "user.overlay.overlay.x",
            "security.overlay.x",
            "system.overlay.x",
            "security.selinux",
        ] {
            assert_eq!(attrs(name), Ok(false), "{name}");
        }
        for name in ["user.x", "security.selinuxx", "user.overlay", "overlay.x"] {
            assert_eq!(attrs(name), Ok(true), "{name}");
        }
        for name in ["user.", "trusted.", "security.", "system.", ""] {
            let e = attrs(name).err().unwrap();
            assert!(
                e.contains("`f`") && e.contains("not the name"),
                "{name}: {e}"
            );
        }
    }

    /// The chunks of a file are not entries of the layer: its image and its
    /// identity are those of the table without them.
    #[test]
    fn the_chunks_of_a_file_change_nothing_of_the_image() {
        let mut entries = sample();
        let at = entries
            .iter()
            .position(|e| e.name == "usr/bin/busybox")
            .unwrap();
        entries[at].chunk_digest = Some(format!("sha256:{}", "1".repeat(64)));
        entries[at].chunk_size = 600;
        let mut chunked = entries.clone();
        for i in 1..3u64 {
            let mut chunk = entry("usr/bin/busybox", TocEntryType::Chunk);
            chunk.chunk_digest = Some(format!("sha256:{}", format!("{i}").repeat(64)));
            (chunk.chunk_size, chunk.chunk_offset) = (200, 600 + 200 * (i - 1));
            chunked.insert(at + i as usize, chunk);
        }
        let alg = velarx_types::digest::Algorithm::Sha256;
        let (plain, cut) = (
            layer_image(&entries).unwrap(),
            layer_image(&chunked).unwrap(),
        );
        assert_eq!(plain.identity(alg).unwrap(), cut.identity(alg).unwrap());
    }

    #[test]
    fn a_symlink_with_no_target_is_refused() {
        let link = entry("usr/l", TocEntryType::Symlink);
        let e = node_of(&link, &Inline::NONE).err().unwrap();
        assert!(e.contains("usr/l") && e.contains("no target"), "{e}");
    }

    fn file(name: &str, byte: u8, size: u64) -> TocEntry {
        let mut e = entry(name, TocEntryType::Reg);
        (e.size, e.fsverity) = (
            size,
            velarx_storage::to_toc(&format!(
                "fsverity-sha256-12:{}",
                format!("{byte:02x}").repeat(32)
            )),
        );
        e
    }

    pub(crate) fn sample() -> Vec<TocEntry> {
        let mut link = entry("usr/bin/sh", TocEntryType::Symlink);
        link.link_name = Some("busybox".into());
        let mut hard = entry("usr/bin/ls", TocEntryType::Hardlink);
        hard.link_name = Some("usr/bin/busybox".into());
        let mut dev = entry("dev/null", TocEntryType::Char);
        (dev.dev_major, dev.dev_minor) = (Some(1), Some(3));
        let mut owned = file("home/u/f", 3, 7);
        (owned.uid, owned.gid) = (1000, 100);
        let mut cap = file("usr/bin/ping", 4, 9);
        cap.xattrs.insert(
            "security.capability".into(),
            "AQAAAgAgAAAAAAAAAAAAAAAAAAA=".into(),
        );
        // the image's own overlay attributes are not kept
        cap.xattrs
            .insert("trusted.overlay.opaque".into(), "eQ==".into());
        let mut long = entry("usr/long", TocEntryType::Symlink);
        long.link_name = Some("x".repeat(3000));
        let mut many: Vec<TocEntry> = (0..600)
            .map(|i| file(&format!("many/file-with-a-long-name-{i:04}"), 5, i + 1))
            .collect();
        many.push(entry("many", TocEntryType::Dir));
        let mut out = vec![
            entry("usr", TocEntryType::Dir),
            entry("usr/bin", TocEntryType::Dir),
            file("usr/bin/busybox", 1, 1000),
            hard,
            link,
            long,
            cap,
            dev,
            file("etc/implied/f", 2, 5),
            owned,
            entry("empty", TocEntryType::Reg),
            entry("fifo", TocEntryType::Fifo),
            entry("var/.wh.gone", TocEntryType::Reg),
            entry("opt", TocEntryType::Dir),
            entry("opt/.wh..wh..opq", TocEntryType::Reg),
            entry("srv/.wh.d", TocEntryType::Reg),
            entry("srv/d", TocEntryType::Dir),
            file("srv/d/x", 6, 1),
        ];
        out.append(&mut many);
        out
    }

    /// The attributes of an inode, as the reader of composefs-rs has them.
    fn their_xattrs(inode: &composefs::erofs::reader::InodeType) -> Vec<(Vec<u8>, Vec<u8>)> {
        use composefs::erofs::format::XATTR_PREFIXES;
        use composefs::erofs::reader::InodeOps;
        let mut out = Vec::new();
        let Some(section) = inode.xattrs().unwrap() else {
            return out;
        };
        assert!(section.shared().unwrap().is_empty(), "no shared attribute");
        for x in section.local().unwrap() {
            let x = x.unwrap();
            let mut name = XATTR_PREFIXES[usize::from(x.header.name_index)].to_vec();
            name.extend_from_slice(x.suffix().unwrap());
            out.push((name, x.value().unwrap().to_vec()));
        }
        out
    }

    /// The entries (not `.` and `..`) of a directory, as the reader of
    /// composefs-rs has them.
    fn their_entries(
        img: &composefs::erofs::reader::Image,
        inode: &composefs::erofs::reader::InodeType,
    ) -> Vec<(Vec<u8>, u64)> {
        use composefs::erofs::reader::{DirectoryBlock, InodeOps};
        use zerocopy::FromBytes as _;
        let mut out = Vec::new();
        let mut add = |block: &DirectoryBlock| {
            for e in block.entries().unwrap() {
                let e = e.unwrap();
                if e.name != b"." && e.name != b".." {
                    out.push((e.name.to_vec(), e.nid()));
                }
            }
        };
        // (the full blocks first, then the one after the inode: the order of
        // the names)
        for b in img.inode_blocks(inode).unwrap() {
            add(img.directory_block(b).unwrap());
        }
        if let Some(inline) = inode.inline() {
            add(DirectoryBlock::ref_from_bytes(inline).unwrap());
        }
        out
    }

    /// Each node of an image read with the reader of composefs-rs: path,
    /// mode, owners, size, link, device, attributes.
    pub(crate) fn listing(image: &[u8]) -> Vec<String> {
        use composefs::erofs::reader::{Image, InodeHeader, InodeType};
        let img = Image::open(image).unwrap();
        let mut out = Vec::new();
        let mut todo = vec![(img.sb.root_nid.get() as u64, String::new())];
        while let Some((nid, path)) = todo.pop() {
            let inode = img.inode(nid).unwrap();
            let InodeType::Extended(i) = &inode else {
                panic!("a compact inode");
            };
            let (uid, gid) = (i.header.uid.get(), i.header.gid.get());
            let mtime = i.header.mtime.get();
            let mut xs: Vec<String> = their_xattrs(&inode)
                .into_iter()
                .map(|(n, v)| format!("{}={}", n.escape_ascii(), v.escape_ascii()))
                .collect();
            xs.sort();
            let mode = inode.mode().0.get();
            out.push(format!(
                "{path} {mode:o} {uid}:{gid} {mtime} {} {} {} {:?}",
                inode.size(),
                inode.nlink(),
                inode.u(),
                xs
            ));
            if mode & 0o170000 == 0o040000 {
                for (name, child) in their_entries(&img, &inode) {
                    todo.push((child, format!("{path}/{}", name.escape_ascii())));
                }
            }
        }
        out.sort();
        out
    }

    /// Everything the tree the file system serves says of each node of
    /// `image`, against the reader of composefs-rs.
    fn assert_read_as_composefs_reads(image: &[u8]) {
        use composefs::erofs::reader::{Image, InodeHeader, InodeOps, InodeType};
        use std::time::{Duration, UNIX_EPOCH};
        let img = Image::open(image).unwrap();
        let layer = crate::erofs_tree::Layer::open(Box::new(image.to_vec())).unwrap();
        assert_eq!(layer.root(), u64::from(img.sb.root_nid.get()));
        let mut todo = vec![(layer.root(), String::new())];
        while let Some((nid, path)) = todo.pop() {
            let inode = img.inode(nid).unwrap();
            let InodeType::Extended(i) = &inode else {
                panic!("a compact inode");
            };
            let mode = inode.mode().0.get();
            let kind = mode & 0o170000;
            let a = layer.attr(nid).unwrap();
            assert_eq!(layer.mode(nid), Some(mode), "{path}");
            assert_eq!(
                (a.uid, a.gid, a.size, a.nlink),
                (
                    i.header.uid.get(),
                    i.header.gid.get(),
                    inode.size(),
                    inode.nlink()
                ),
                "{path}"
            );
            let mtime = UNIX_EPOCH + Duration::new(i.header.mtime.get(), i.header.mtime_nsec.get());
            assert_eq!(a.mtime, mtime, "{path}");
            let device = kind == 0o020000 || kind == 0o060000;
            assert_eq!(a.rdev, if device { inode.u() } else { 0 }, "{path}");
            assert!(layer.raw_xattrs(nid) == their_xattrs(&inode), "{path}");
            // the data the image holds: the blocks, then what follows the inode
            let data = || {
                let mut data = Vec::new();
                for b in img.inode_blocks(&inode).unwrap() {
                    data.extend_from_slice(img.block(b).unwrap());
                }
                data.extend_from_slice(inode.inline().unwrap_or_default());
                data.truncate(inode.size() as usize);
                data
            };
            if kind == 0o120000 {
                assert!(layer.readlink(nid).unwrap() == data(), "{path}");
            }
            if let Some(held) = layer.read_held(nid, 0, usize::MAX) {
                assert!(held.unwrap() == data(), "{path}");
            }
            if kind == 0o040000 {
                let mut names = Vec::new();
                layer
                    .readdir(nid, &mut |child, _, name| {
                        names.push((name.to_vec(), child));
                        false
                    })
                    .unwrap();
                assert!(names == their_entries(&img, &inode), "{path}");
                assert!(layer.parent(nid).is_some());
                for (name, child) in names {
                    assert_eq!(layer.lookup(nid, &name), Some(child));
                    todo.push((child, format!("{path}/{}", name.escape_ascii())));
                }
            }
        }
    }

    /// The reader of the tree the file system serves finds in an image what
    /// the reader of composefs-rs finds there: in the image of a table, and
    /// in one that holds its files, with the shapes at the edges.
    #[test]
    fn the_reader_reads_what_composefs_reads() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use composefs::erofs::reader::{Image, InodeOps};
        assert_read_as_composefs_reads(&layer_image(&sample()).unwrap().image);

        let mut contents = crate::inline_tests::Contents::new();
        let (mut entries, _) = crate::inline_tests::layer_of(&mut contents);
        // a target that does not fit after the inode: in a block of its own
        let mut link = entry("plain-link", TocEntryType::Symlink);
        link.link_name = Some("x".repeat(4033));
        entries.push(link);
        // the largest value of an attribute
        let mut huge = entry("huge", TocEntryType::Reg);
        huge.xattrs
            .insert("user.huge".into(), STANDARD.encode(vec![b'h'; 65535]));
        entries.push(huge);
        // a directory whose one block does not fit after its inode
        entries.extend((0..16).map(|i| entry(&format!("edge/{i:0240}"), TocEntryType::Reg)));
        let (image, _) = crate::inline_tests::written(&entries, &contents, -1);
        assert_read_as_composefs_reads(&image);

        let layer = crate::erofs_tree::Layer::open(Box::new(image.clone())).unwrap();
        let img = Image::open(&image).unwrap();
        for name in ["plain-link", "edge"] {
            let nid = layer.lookup(layer.root(), name.as_bytes()).unwrap();
            assert!(img.inode(nid).unwrap().inline().is_none(), "{name}");
        }
    }

    /// A name with a NUL, which the image could not say, is refused.
    #[test]
    fn a_name_with_a_nul_is_refused() {
        for name in ["a\0b", "d\0/f", "d/.wh.x\0"] {
            let e = layer_image(&[file(name, 1, 3)]).err().unwrap();
            assert!(e.contains("has a NUL"), "{e}");
        }
    }

    /// The identity of a layer is what manifests state and what every store
    /// of every driver records for the same layer, made by this velarx or a
    /// later one: its digest is pinned here, so that a change of the EROFS
    /// that is made, or of how it is measured, is seen (it would make the
    /// layers pushed before it differ from the same layers pulled after).
    #[test]
    fn the_identity_of_a_layer_is_pinned() {
        use velarx_types::digest::Algorithm;
        let entries = sample();
        let id = layer_identity(Algorithm::Sha256, &entries).unwrap();
        assert_eq!(
            id.erofs,
            velarx_storage::composefs_digest_of(
                Algorithm::Sha256,
                &layer_image(&entries).unwrap().image
            )
        );
        assert_eq!(
            id.erofs,
            "sha256:9abd9e6bf81f13a181dd478e0d9a8c789901303fccd1df06b0a18ada6c82be07"
        );
        assert_eq!(id.owners, "[[0,1000],[0,100]]");
        let id512 = layer_identity(Algorithm::Sha512, &entries).unwrap();
        assert_eq!(
            id512.erofs,
            "sha512:2a694b8c7bb0efc55aa7249e10727dbd0c141ab8f710baf9be077c0de9266f4fd1a3d83805a0c941c2bffd907a152184edc836c406ae2710bcbbd1769207ba10"
        );
    }

    /// The root and a directory the layer adds to and does not list are
    /// plain: 0755, root, no time, no attributes but the one that says the
    /// root is not listed.
    #[test]
    fn the_root_and_the_parents_of_a_layer_are_plain() {
        let list = listing(&layer_image(&[file("a/b/c", 2, 3)]).unwrap().image);
        for dir in ["", "/a", "/a/b"] {
            let l = list
                .iter()
                .find(|l| l.starts_with(&format!("{dir} ")))
                .unwrap();
            assert!(l.starts_with(&format!("{dir} 40755 0:0 0 ")), "{l}");
            let attrs = match dir {
                "" => r#" ["trusted.overlay.unlisted=y"]"#,
                _ => " []",
            };
            assert!(l.ends_with(attrs), "{l}");
        }
    }

    #[test]
    fn the_image_is_the_same_whatever_the_order_of_the_paths() {
        let entries = sample();
        let a = layer_image(&entries).unwrap();
        // (the entries of a path keep their order, and so do the links after
        // the files: the rest is free)
        let linked = |e: &TocEntry| e.entry_type == TocEntryType::Hardlink;
        let mut reversed = entries.clone();
        reversed.reverse();
        reversed.sort_by_key(linked);
        let b = layer_image(&reversed).unwrap();
        let mut shuffled = entries.clone();
        // a fixed permutation: every third entry first
        shuffled.sort_by_key(|e| (linked(e), e.name.len() % 3, e.name.clone()));
        let c = layer_image(&shuffled).unwrap();
        assert!(a.image == b.image && a.image == c.image);
        assert_eq!(a.index, b.index);
        assert_eq!(
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, &a.image),
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, &c.image)
        );
    }

    /// A whiteout of no name, of `.` or of `..` hides nothing: the
    /// directory gets no entry of those names.
    #[test]
    fn a_whiteout_of_no_name_hides_nothing() {
        let entries = vec![
            entry("d", TocEntryType::Dir),
            entry("d/.wh.", TocEntryType::Reg),
            entry("d/.wh..", TocEntryType::Reg),
            entry("d/.wh...", TocEntryType::Reg),
            entry("d/.wh.x", TocEntryType::Reg),
        ];
        let list = listing(&layer_image(&entries).unwrap().image);
        let names: Vec<&str> = list
            .iter()
            .filter_map(|l| l.split(' ').next())
            .filter(|p| p.starts_with("/d/"))
            .collect();
        assert_eq!(names, ["/d/x"], "{list:#?}");
    }

    #[test]
    fn the_image_reads_back_as_an_overlay_layer() {
        let built = layer_image(&sample()).unwrap();
        let list = listing(&built.image);
        let find = |p: &str| {
            list.iter()
                .find(|l| l.starts_with(&format!("{p} ")))
                .unwrap_or_else(|| panic!("{p} not in {list:#?}"))
                .clone()
        };
        let busybox = find("/usr/bin/busybox");
        assert!(
            busybox.contains("100644 0:0 1704164645 1000 2 31"),
            "{busybox}"
        );
        assert!(
            busybox.contains(&format!("trusted.overlay.redirect=/01/{}", "01".repeat(31))),
            "{busybox}"
        );
        // (version 0, 4 + 32 bytes, no flags, sha256, the digest)
        assert!(
            busybox.contains(r"trusted.overlay.metacopy=\\x00$\\x00\\x01\\x01"),
            "{busybox}"
        );
        // the hard link is the same inode
        assert_eq!(
            find("/usr/bin/ls").split_once(' ').unwrap().1,
            busybox.split_once(' ').unwrap().1
        );
        assert!(find("/usr/bin/sh").starts_with("/usr/bin/sh 120644 0:0 1704164645 7 1"));
        assert!(find("/usr/long").contains(" 3000 "));
        let ping = find("/usr/bin/ping");
        assert!(ping.contains("security.capability="), "{ping}");
        assert!(!ping.contains("opaque"), "{ping}");
        assert!(find("/dev/null").contains(&format!(" {}", 259)));
        // the whiteout, the opaque directories, the plain implied directory
        assert!(find("/var/gone").starts_with("/var/gone 20000 0:0 0 0 1 0"));
        assert!(find("/opt").contains("trusted.overlay.opaque=y"));
        assert!(find("/srv/d").contains("trusted.overlay.opaque=y"));
        assert!(find("/etc/implied").starts_with("/etc/implied 40755 0:0 0 "));
        assert!(find("/home/u/f").contains(" 1000:100 "));
        assert_eq!(built.owners, (vec![0, 1000], vec![0, 100]));
        // a directory of several blocks
        let many = find("/many");
        assert!(many.contains("40755"), "{many}");
        assert_eq!(list.iter().filter(|l| l.starts_with("/many/")).count(), 600);
        let index = crate::erofs_tree::Index::from_bytes(Box::new(built.index)).unwrap();
        assert_eq!(index.count(), 6);
    }

    /// The overlay never reads the attribute on the root of a lower layer:
    /// the image of a layer with a marker in its root has none there.
    #[test]
    fn the_root_of_a_layer_is_never_opaque() {
        let built = layer_image(&[
            entry(".wh..wh..opq", TocEntryType::Reg),
            entry("d/.wh..wh..opq", TocEntryType::Reg),
        ])
        .unwrap();
        let layer = crate::erofs_tree::Layer::open(Box::new(built.image)).unwrap();
        assert!(!layer.is_opaque(layer.root()));
        let d = layer.lookup(layer.root(), b"d").unwrap();
        assert!(layer.is_opaque(d));
    }

    /// What erofs-utils says of the image, where it is installed (and, with
    /// `VELARX_EROFS_SAMPLE`, the image is left there to be mounted).
    #[test]
    fn fsck_erofs_finds_the_image_sound() {
        let built = layer_image(&sample()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("layer.erofs");
        std::fs::write(&path, &built.image).unwrap();
        if let Some(keep) = std::env::var_os("VELARX_EROFS_SAMPLE") {
            std::fs::write(keep, &built.image).unwrap();
        }
        let out = match std::process::Command::new("fsck.erofs")
            .arg("--extract")
            .arg(&path)
            .output()
        {
            Ok(o) => o,
            Err(_) => return eprintln!("skipped: no fsck.erofs"),
        };
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A link may name another link of the layer, whatever their order; a
    /// link to a file the layer does not have (of a layer below) is an
    /// error, as when podman extracts the layer: the image of a layer is
    /// the same in every image that has it.
    #[test]
    fn a_hard_link_names_a_file_of_its_layer() {
        let mut a = entry("a/first", TocEntryType::Hardlink);
        a.link_name = Some("b/second".into());
        let mut b = entry("b/second", TocEntryType::Hardlink);
        b.link_name = Some("c/file".into());
        // (a link names a file the archive has at that point: a chain goes
        // from the file on)
        let built = layer_image(&[file("c/file", 1, 3), b, a]).unwrap();
        let list = listing(&built.image);
        let of = |p: &str| {
            let l = list
                .iter()
                .find(|l| l.starts_with(&format!("{p} ")))
                .unwrap();
            l.split_once(' ').unwrap().1.to_string()
        };
        assert_eq!(of("/a/first"), of("/c/file"));
        assert_eq!(of("/b/second"), of("/c/file"));
        assert!(of("/c/file").contains(" 3 3 "), "{}", of("/c/file"));
        let mut below = entry("etc/g", TocEntryType::Hardlink);
        below.link_name = Some("etc/f".into());
        let e = layer_image(&[entry("etc", TocEntryType::Dir), below])
            .err()
            .unwrap();
        assert!(
            e.contains("`etc/g`: a hard link to `etc/f`, which the layer does not have"),
            "{e}"
        );
    }

    /// A layer as the tests of the order of its entries give it: a file is
    /// the byte of its content.
    #[derive(Debug)]
    enum T {
        File(u8),
        Dir,
        Link(&'static str),
    }

    fn layer(spec: &[(&str, T)]) -> Vec<TocEntry> {
        spec.iter()
            .map(|(name, t)| match t {
                T::File(byte) => file(name, *byte, 1),
                T::Dir => entry(name, TocEntryType::Dir),
                T::Link(to) => {
                    let mut e = entry(name, TocEntryType::Hardlink);
                    e.link_name = Some(to.to_string());
                    e
                }
            })
            .collect()
    }

    /// The content of the files the entries make when `tar` extracts them.
    fn extracted(spec: &[(&str, T)]) -> Result<BTreeMap<String, u8>, String> {
        fn walk(dir: &std::path::Path, prefix: &str, out: &mut BTreeMap<String, u8>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let e = e.unwrap();
                let path = format!("{prefix}{}", e.file_name().to_str().unwrap());
                if e.path().is_dir() {
                    walk(&e.path(), &format!("{path}/"), out);
                } else {
                    out.insert(path, std::fs::read(e.path()).unwrap()[0]);
                }
            }
        }
        let mut tar = tar::Builder::new(Vec::new());
        for (name, t) in spec {
            let mut h = tar::Header::new_gnu();
            h.set_mode(0o755);
            h.set_size(0);
            match t {
                T::File(byte) => {
                    h.set_entry_type(tar::EntryType::Regular);
                    h.set_size(1);
                    tar.append_data(&mut h, name, &[*byte][..])
                }
                T::Dir => {
                    h.set_entry_type(tar::EntryType::Directory);
                    tar.append_data(&mut h, name, std::io::empty())
                }
                T::Link(to) => {
                    h.set_entry_type(tar::EntryType::Link);
                    tar.append_link(&mut h, name, to)
                }
            }
            .unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("layer.tar"), tar.into_inner().unwrap()).unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let tar = std::process::Command::new("tar")
            .args(["-xf", "layer.tar", "-C", "root"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        if !tar.status.success() {
            return Err(String::from_utf8_lossy(&tar.stderr).into());
        }
        let mut out = BTreeMap::new();
        walk(&root, "", &mut out);
        Ok(out)
    }

    /// The byte of the content a stub of an image (or an entry) stands for.
    fn byte_of(fsverity_hex: &str) -> u8 {
        u8::from_str_radix(&fsverity_hex[..2], 16).unwrap()
    }

    fn in_image(spec: &[(&str, T)]) -> Result<BTreeMap<String, u8>, String> {
        let image = layer_image(&layer(spec))?.image;
        Ok(listing(&image)
            .iter()
            .filter_map(|l| {
                let (path, rest) = l.split_once(' ').unwrap();
                let at = rest.find("redirect=/")? + "redirect=/".len();
                Some((path[1..].to_string(), byte_of(&rest[at..])))
            })
            .collect())
    }

    fn in_merged(spec: &[(&str, T)]) -> Result<BTreeMap<String, u8>, String> {
        let entries = layer(spec);
        let tree = crate::MergedTree::build_entries(&[&entries])?;
        let mut out = BTreeMap::new();
        let mut todo = vec![(crate::merged::ROOT, String::new())];
        while let Some((n, path)) = todo.pop() {
            let node = tree.node(n).unwrap();
            if let Some(d) = &node.entry.fsverity {
                out.insert(path.clone(), byte_of(&d.hex()));
            }
            for (name, &c) in &node.children {
                let name = String::from_utf8_lossy(name);
                let sep = if path.is_empty() { "" } else { "/" };
                todo.push((c, format!("{path}{sep}{name}")));
            }
        }
        Ok(out)
    }

    const LONG: &str = "a-directory-with-a-name-of-more-than-one-hundred-bytes-as-tar-headers-have/and-a-file-in-it";

    /// What a path names follows the order of the entries, as in an
    /// extraction, for the image of the layer and for the merged view.
    #[test]
    fn a_layer_is_what_an_extraction_of_its_entries_makes() {
        use T::*;
        let cases: &[&[(&str, T)]] = &[
            // a link keeps the file it was made to, whatever comes after
            &[("f", File(1)), ("l", Link("f")), ("f", File(2))],
            // a file after a link of its name replaces it, a link after a
            // file replaces it: the order decides, not the type
            &[("f", File(1)), ("g", File(2)), ("f", Link("g"))],
            &[("g", File(2)), ("f", Link("g")), ("f", File(1))],
            // a chain, and a link to a link of the chain
            &[
                ("f", File(1)),
                ("a", Link("f")),
                ("b", Link("a")),
                ("f", File(2)),
                ("c", Link("b")),
            ],
            // a link to what comes later, or to nothing
            &[("l", Link("f")), ("f", File(1))],
            &[("l", Link("missing"))],
            // a link to a directory
            &[("d", Dir), ("l", Link("d"))],
            // a parent that is not a directory, a directory that is
            // not one any more, a file that becomes one
            &[("a", File(1)), ("a/b", File(2))],
            &[("a/b", File(2)), ("a", File(1))],
            &[("a", File(1)), ("a", Dir)],
            &[("a", Dir), ("a/b", File(1)), ("a", Link("a/b"))],
            &[("a", File(1)), ("a/.wh.b", File(2))],
            &[("a", File(1)), ("a/.wh..wh..opq", File(2))],
            // what is fine: parents the layer does not list, a directory
            // again, a file over a file, names spelled with `./`, long names
            &[
                ("a/b/c", File(1)),
                ("a", Dir),
                ("a/b", Dir),
                ("a/b/c", File(2)),
            ],
            &[("./a", File(1)), ("b", Link("./a")), ("./c/", Dir)],
            &[(LONG, File(1)), ("l", Link(LONG)), ("d/l", Link("l"))],
        ];
        for spec in cases {
            let want = extracted(spec).ok();
            assert_eq!(in_image(spec).ok(), want, "image of {spec:?}");
            assert_eq!(in_merged(spec).ok(), want, "merged view of {spec:?}");
        }
        // (a link to a whiteout, which tar makes, is refused: the image has
        // no file there)
        let spec: &[(&str, T)] = &[("a/.wh.b", File(1)), ("c", Link("a/.wh.b"))];
        assert!(in_image(spec).is_err() && in_merged(spec).is_err());
        let spec: &[(&str, T)] = &[("f", File(1)), ("l", Link("f")), ("f", File(2))];
        assert_eq!(
            in_image(spec).unwrap(),
            BTreeMap::from([("f".to_string(), 2), ("l".to_string(), 1)])
        );
    }

    /// A chain of links is resolved once, not once per link of it, and a
    /// path is walked once, not once per parent.
    #[test]
    fn a_long_chain_of_hard_links_or_a_deep_tree_is_fast() {
        let mut entries = vec![file("f", 1, 1)];
        for i in 0..50_000 {
            let mut l = entry(&format!("l{i}"), TocEntryType::Hardlink);
            l.link_name = Some(if i == 0 {
                "f".into()
            } else {
                format!("l{}", i - 1)
            });
            entries.push(l);
        }
        let deep = "d/".repeat(2000);
        let deep: Vec<TocEntry> = (0..2000)
            .map(|i| file(&format!("{deep}f{i}"), 1, 1))
            .collect();
        let start = std::time::Instant::now();
        for entries in [entries, deep] {
            assert!(layer_image(&entries).is_ok());
            assert!(crate::MergedTree::build_entries(&[&entries]).is_ok());
        }
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    /// A directory a layer does not list costs what one it lists does: a
    /// table of many deep paths, each of its own directories, is as fast
    /// as its directories are many, in the image and in the merged view.
    #[test]
    fn many_deep_paths_are_fast() {
        let chain = "a/".repeat(1999);
        let entries: Vec<TocEntry> = (0..250)
            .map(|i| file(&format!("c{i}/{chain}f"), 1, 1))
            .collect();
        let start = std::time::Instant::now();
        assert!(layer_image(&entries).is_ok());
        let tree = crate::MergedTree::build_entries(&[&entries]).unwrap();
        assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
        assert_eq!(tree.count(), 1 + 250 * 2001);
    }

    /// The directories a layer does not list count as its entries.
    #[test]
    fn a_layer_has_at_most_as_many_paths_as_a_pull_takes() {
        // (each entry has `depth` paths: its directory, the chain, itself)
        let depth = 4096;
        let chain = "a/".repeat(depth - 2);
        let entries: Vec<TocEntry> = (0..MAX_ENTRIES / depth + 1)
            .map(|i| entry(&format!("{i}/{chain}f"), TocEntryType::Fifo))
            .collect();
        let e = resolve_entries(&entries).err().unwrap();
        assert!(e.contains("more than"), "{e}");
        assert!(resolve_entries(&entries[1..]).is_ok());
    }

    /// A deep tree reads back whole: its paths, the names of its nodes.
    #[test]
    fn a_deep_tree_is_whole() {
        let path = format!("{}f", "d/".repeat(100));
        let entries = vec![entry("d", TocEntryType::Dir), file(&path, 1, 1)];
        let listing = listing(&layer_image(&entries).unwrap().image);
        assert!(listing.iter().any(|l| l.starts_with(&format!("/{path} "))));
        let tree = crate::MergedTree::build_entries(&[&entries]).unwrap();
        let mut dir = crate::merged::ROOT;
        for name in path.split('/') {
            dir = tree.lookup(dir, name).unwrap();
            let node = tree.node(dir).unwrap();
            assert!(node.entry.name.ends_with(name), "{}", node.entry.name);
        }
        assert_eq!(tree.resolve(&path), Some(dir));
    }

    /// A path below an entry of the same layer that is not a directory is
    /// refused by the image and by the merged view, whichever comes first
    /// in the layer, and it is no layer for any kind of entry; across
    /// layers a file over a directory (and a directory over a file) is
    /// what an overlay does.
    #[test]
    fn a_path_below_what_is_not_a_directory_is_an_error() {
        let mut link = entry("a", TocEntryType::Hardlink);
        link.link_name = Some("f".into());
        let mut symlink = entry("a", TocEntryType::Symlink);
        symlink.link_name = Some("..".into());
        let parents = [
            (vec![], file("a", 1, 1)),
            (vec![], symlink),
            (vec![], device("a", false, 1, 2)),
            (vec![], entry("a", TocEntryType::Fifo)),
            (vec![file("f", 1, 1)], link),
        ];
        for (before, parent) in parents {
            for first in [true, false] {
                for below in ["a/b", "a/b/c", "a/.wh.b", "a/.wh..wh..opq"] {
                    let child = file(below, 2, 1);
                    let mut entries = before.clone();
                    entries.extend(if first {
                        [parent.clone(), child]
                    } else {
                        [child, parent.clone()]
                    });
                    let what = format!("{:?} then {below}, first: {first}", parent.entry_type);
                    let e = layer_image(&entries).err().unwrap_or_default();
                    assert!(
                        e.contains("not a directory") || e.contains("directory into"),
                        "{what}: {e}"
                    );
                    assert!(
                        crate::MergedTree::build_entries(&[&entries]).is_err(),
                        "{what}"
                    );
                }
            }
        }
        let below = [file("a/b", 1, 1)];
        let over = [file("a", 2, 1)];
        let tree = crate::MergedTree::build_entries(&[&below, &over]).unwrap();
        let a = tree.lookup(crate::merged::ROOT, "a").unwrap();
        assert_eq!(tree.lookup(a, "b"), None);
        assert!(layer_image(&over).is_ok());
        let tree = crate::MergedTree::build_entries(&[&over, &below]).unwrap();
        let a = tree.lookup(crate::merged::ROOT, "a").unwrap();
        assert!(tree.lookup(a, "b").is_some());
    }

    #[test]
    fn what_cannot_be_a_layer_is_an_error() {
        let mut hard = entry("a", TocEntryType::Hardlink);
        hard.link_name = Some("missing".into());
        let e = layer_image(&[hard]).err().unwrap();
        assert!(e.contains("which the layer does not have"), "{e}");
        let e = layer_image(&[entry("../x", TocEntryType::Reg)])
            .err()
            .unwrap();
        assert!(e.contains("goes up"), "{e}");
        let mut f = file("f", 1, 1);
        f.fsverity = None;
        assert!(layer_image(&[f]).is_err());
        let mut root = entry("./", TocEntryType::Hardlink);
        root.link_name = Some("f".into());
        let e = layer_image(&[file("f", 1, 1), root]).err().unwrap();
        assert!(e.contains("turns a directory into another type"), "{e}");
    }
}

#[cfg(test)]
mod corrupt {
    use crate::erofs_tree::{Layer, Layers, Stubs};
    use crate::tree::Tree;
    use crate::view::{ImageTree, ImageView, VIEW_ROOT};

    /// Every node reachable from the root, each asked what the FUSE file
    /// system and the view ask; at most `max` nodes.
    fn walk(tree: &Layers, max: usize) {
        let mut todo = vec![1u64];
        let mut seen = std::collections::HashSet::new();
        while let Some(ino) = todo.pop() {
            if !seen.insert(ino) || seen.len() > max {
                continue;
            }
            let _ = tree.attr(ino);
            let _ = tree.readlink(ino);
            let _ = tree.file(ino);
            let _ = tree.xattrs(ino);
            let mut names = Vec::new();
            let _ = tree.readdir(ino, 0, &mut |_, child, _, name| {
                names.push(String::from_utf8_lossy(name).into_owned());
                todo.push(child);
                names.len() > 64
            });
            for n in names {
                let _ = tree.lookup(ino, &n);
            }
        }
    }

    fn view_walk(view: &ImageView, max: usize) {
        let mut todo = vec![VIEW_ROOT];
        let mut n = 0;
        while let Some(id) = todo.pop() {
            n += 1;
            if n > max {
                return;
            }
            let _ = view.node(id);
            todo.extend(
                view.children(id)
                    .into_iter()
                    .flatten()
                    .take(64)
                    .map(|(_, c)| c),
            );
        }
        let _ = view.resolve_following("usr/bin/sh/../../etc/x");
    }

    /// The image at `path` opened and checked as the FUSE server does.
    fn opened(path: &std::path::Path, accepted: &[String]) -> std::io::Result<Layer> {
        let file = crate::composefs::open_checked_layer_image(path, accepted, false)?;
        Layer::of_checked_file(file, path)
    }

    /// The FUSE file system reads the image it opened and checked, from
    /// the mapping of that descriptor: the name renamed over, then removed,
    /// changes nothing of what it serves.
    #[test]
    fn the_fuse_file_system_reads_the_open_image_not_its_path() {
        let d = tempfile::tempdir().unwrap();
        let image = d.path().join("layer.erofs");
        let good = super::layer_image(&super::tests::sample()).unwrap().image;
        std::fs::write(&image, &good).unwrap();
        let accepted = [velarx_storage::composefs_digest_of(
            velarx_types::digest::Algorithm::Sha256,
            &good,
        )];
        let layer = opened(&image, &accepted).unwrap();
        let other = d.path().join("other");
        std::fs::write(&other, b"not an image").unwrap();
        std::fs::rename(&other, &image).unwrap();
        std::fs::remove_file(&image).unwrap();
        let tree = Layers::new(vec![layer], None, true, Stubs::Every);
        let mut ino = tree.lookup(1, "layer1").unwrap();
        for c in ["usr", "bin", "ping"] {
            ino = tree.lookup(ino, c).unwrap();
        }
        assert!(tree.attr(ino).is_some());
        assert!(!tree.xattrs(ino).unwrap().is_empty());
        walk(&tree, 2000);
    }

    /// An image file cut short or with bytes changed (a store without
    /// fs-verity, not enforced) is an error or another tree for the FUSE
    /// file system, never a crash.
    #[test]
    fn a_cut_or_corrupt_image_file_is_an_error_not_a_crash() {
        let good = super::layer_image(&super::tests::sample()).unwrap().image;
        let mut changed = good.clone();
        changed[super::SUPERBLOCK_OFFSET + super::SUPERBLOCK_SIZE..][..64].fill(0xff);
        let d = tempfile::tempdir().unwrap();
        let images = [
            good[..100].to_vec(),
            good[..good.len() / 2].to_vec(),
            good[..good.len() - 1].to_vec(),
            changed,
        ];
        for (i, bytes) in images.iter().enumerate() {
            let path = d.path().join(format!("{i}.erofs"));
            std::fs::write(&path, bytes).unwrap();
            let accepted = [velarx_storage::composefs_digest_of(
                velarx_types::digest::Algorithm::Sha256,
                bytes,
            )];
            let outcome = std::panic::catch_unwind(|| match opened(&path, &accepted) {
                Ok(layer) => {
                    walk(&Layers::new(vec![layer], None, true, Stubs::Every), 2000);
                    true
                }
                Err(e) => {
                    assert!(e.to_string().contains(&format!("{i}.erofs")), "{e}");
                    false
                }
            });
            match (i, outcome) {
                (0, Ok(opened)) => assert!(!opened, "an image of 100 bytes is refused"),
                (_, Ok(_)) => {}
                (_, Err(_)) => panic!("image {i}: a panic"),
            }
        }
    }

    /// An image that is not one the generator makes (cut, or with bytes
    /// changed) is an error or reads as another tree: never a panic.
    #[test]
    fn a_corrupt_image_is_never_a_panic() {
        let good = super::layer_image(&super::tests::sample()).unwrap().image;
        // (a fixed sequence: xorshift)
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..300 {
            let mut bytes = good.clone();
            match round % 3 {
                0 => bytes.truncate(next() as usize % bytes.len()),
                _ => {
                    for _ in 0..1 + next() % 8 {
                        let at = next() as usize % bytes.len();
                        bytes[at] = next() as u8;
                    }
                }
            }
            let outcome = std::panic::catch_unwind(|| {
                let Ok(layer) = Layer::open(Box::new(bytes.clone())) else {
                    return;
                };
                walk(&Layers::new(vec![layer], None, true, Stubs::Every), 2000);
                let Ok(layer) = Layer::open(Box::new(bytes.clone())) else {
                    return;
                };
                view_walk(&ImageView::new(vec![layer]), 2000);
            });
            assert!(outcome.is_ok(), "round {round}");
        }
        // what the writer does not make is refused: another magic or block
        // size, inodes or shared attributes that do not start at block 0, a
        // root that is a compact inode or has shared attributes
        let sb = super::SUPERBLOCK_OFFSET;
        let root = sb + super::SUPERBLOCK_SIZE;
        for (at, byte) in [(sb, 0), (sb + 12, 9), (sb + 40, 1), (sb + 44, 1), (root, 4)] {
            let mut bytes = good.clone();
            assert_ne!(bytes[at], byte);
            bytes[at] = byte;
            assert!(Layer::open(Box::new(bytes)).is_err(), "byte {at}");
        }
        let mut entries = super::tests::sample();
        let mut top = crate::dir_entry("./");
        top.entry_type = velarx_storage::TocEntryType::Dir;
        top.xattrs.insert("user.x".into(), "eQ==".into());
        entries.push(top);
        let mut shared = super::layer_image(&entries).unwrap().image;
        assert!(Layer::open(Box::new(shared.clone())).is_ok());
        // (the count of the shared attributes, after the name filter)
        shared[root + 64 + 4] = 1;
        assert!(Layer::open(Box::new(shared)).is_err());
        // a time past what the system can say, a directory that holds its
        // parent: what bytes changed by hand give
        let mut bytes = good.clone();
        bytes[root + 32..root + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        let tree = Layers::new(
            vec![Layer::open(Box::new(bytes)).unwrap()],
            None,
            true,
            Stubs::Every,
        );
        let layer1 = tree.lookup(1, "layer1").unwrap();
        assert!(tree.attr(layer1).is_some());
        walk(&tree, 2000);
        // `/usr` names the root: the view does not go round
        let mut bytes = good.clone();
        let layer = Layer::open(Box::new(good.clone())).unwrap();
        let usr = layer.lookup(layer.root(), b"usr").unwrap();
        // (the entry of the directory in the root's: its nid, then the
        // file type of a directory at 10)
        let at = (root..bytes.len() - 12)
            .find(|&i| bytes[i..i + 8] == usr.to_le_bytes() && bytes[i + 10] == 2)
            .unwrap();
        bytes[at..at + 8].copy_from_slice(&layer.root().to_le_bytes());
        let view = ImageView::new(vec![Layer::open(Box::new(bytes)).unwrap()]);
        assert!(view.resolve("usr").is_none());
        assert!(view.resolve("usr/usr/usr").is_none());
        let good = ImageView::new(vec![layer]);
        assert!(good.resolve("usr/bin/busybox").is_some());
    }

    /// The attributes of the overlay that an image may have are those the
    /// generator writes: another one, or one of the overlay of a user
    /// namespace, is not served.
    #[test]
    fn an_image_cannot_steer_the_overlay() {
        let good = super::layer_image(&super::tests::sample()).unwrap().image;
        // `security.capability` of usr/bin/ping made another name of 10
        // bytes: the header of an attribute is its name's length, the index
        // of its prefix, the length of its value
        let at = good.windows(10).position(|w| w == b"capability").unwrap();
        for (index, suffix) in [(1u8, b"overlay.ab"), (4, b"overlay.up")] {
            let mut bytes = good.clone();
            bytes[at - 3] = index;
            bytes[at..at + 10].copy_from_slice(suffix);
            let tree = Layers::new(
                vec![Layer::open(Box::new(bytes)).unwrap()],
                None,
                true,
                Stubs::Every,
            );
            let mut ino = tree.lookup(1, "layer1").unwrap();
            for c in ["usr", "bin", "ping"] {
                ino = tree.lookup(ino, c).unwrap();
            }
            let names: Vec<String> = tree.xattrs(ino).unwrap().into_iter().map(|x| x.0).collect();
            assert_eq!(
                names,
                ["user.overlay.metacopy", "user.overlay.redirect"],
                "{index}"
            );
        }
    }
}
