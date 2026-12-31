// SPDX-License-Identifier: Apache-2.0
//! The targets of the reader of the EROFS images of the layers, which the
//! FUSE file system serves (`erofs_tree::Layers`) and the engine reads
//! (`view::ImageView`): images and indexes as bytes (`erofs_layer`,
//! `erofs_index`), and images the writer makes from the entries a pull
//! keeps of a table of contents, checked, then damaged (`erofs_stack`).

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use velarx_fuse::erofs_tree::{Index, Layer, Layers, Stubs, DATA_DIR};
use velarx_fuse::layer_erofs::{write_layer_image, Inline};
use velarx_fuse::view::{ImageTree, ImageView, VIEW_ROOT};
use velarx_fuse::{MergedTree, Tree};
use velarx_storage::{TocEntry, TocEntryType};
use velarx_types::digest::{Algorithm, Digest};

/// The inode of the root of the file system.
const ROOT: u64 = 1;
/// The most nodes a walk visits, and the most names of a directory.
const NODES: usize = 2000;
const NAMES: usize = 512;

/// Where a walk reads: the offset and the length of a read of a held file,
/// and how many entries of a directory a second listing skips.
#[derive(Clone, Copy)]
struct Reads {
    offset: u64,
    len: usize,
    skip: usize,
}

/// Entries: the inode, the kind (as it prints: the type is `fuser`'s) and
/// the name.
type Entries = Vec<(u64, String, Vec<u8>)>;

/// The entries of `dir` from `offset`, at most [`NAMES`], and the offset to
/// go on after each.
fn list(tree: &Layers, dir: u64, offset: u64) -> (bool, Entries, Vec<u64>) {
    let mut out = Vec::new();
    let mut offsets = Vec::new();
    let r = tree.readdir(dir, offset, &mut |next, ino, kind, name| {
        out.push((ino, format!("{kind:?}"), name.to_vec()));
        offsets.push(next);
        out.len() >= NAMES
    });
    (r.is_ok(), out, offsets)
}

/// The stub of `digest` followed to the data-only layer, as the overlay
/// follows its redirect.
fn follow(tree: &Layers, digest: &str, written: bool) {
    let Some(data) = tree.lookup(ROOT, DATA_DIR) else {
        return;
    };
    let hex = digest.rsplit(':').next().unwrap_or_default();
    let (Some(dir), Some(name)) = (hex.get(..2), hex.get(2..)) else {
        return;
    };
    let file = tree
        .lookup(data, dir)
        .and_then(|d| tree.lookup(d, name))
        .and_then(|f| Some((f, tree.attr(f)?, tree.file(f)?)));
    if written {
        let (_, attr, file) = file.expect("a stub has its file in the index");
        assert_eq!(format!("{:?}", attr.kind), "RegularFile");
        assert_eq!(file.digest.as_deref(), Some(digest));
    }
}

/// Every node reachable from the root of `tree`, each asked what the FUSE
/// file system asks: the attributes, the target of a link, the file, what
/// an image holds of it (whole, and in parts), its attributes, its entries
/// (whole, and from an offset) and each of them looked up by name; a stub
/// is followed to the data-only layer.  With `written` (the images and the
/// indexes are those of the writer) what is listed is what is found.
fn walk_tree(tree: &Layers, reads: Reads, written: bool) {
    let _ = tree.nodes();
    let mut todo = vec![ROOT];
    let mut seen = HashSet::new();
    while let Some(ino) = todo.pop() {
        if seen.len() >= NODES || !seen.insert(ino) {
            continue;
        }
        let attr = tree.attr(ino);
        let _ = tree.readlink(ino);
        let _ = tree.xattrs(ino);
        let file = tree.file(ino);
        if let Some(digest) = file.as_ref().and_then(|f| f.digest.as_deref()) {
            follow(tree, digest, written);
        }
        let _ = tree.read_held(ino, u64::MAX, usize::MAX);
        let whole = tree.read_held(ino, 0, usize::MAX);
        if written && file.as_ref().is_some_and(|f| f.inline) {
            assert!(matches!(whole, Some(Ok(_))), "a held file is read");
        }
        if let Some(Ok(whole)) = whole {
            for (offset, len) in [(0, 8192), (reads.offset, reads.len)] {
                let part = tree.read_held(ino, offset, len);
                let part = part.expect("a held file").expect("a part of it");
                let from = usize::try_from(offset).map_or(whole.len(), |o| o.min(whole.len()));
                assert_eq!(part, whole[from..][..len.min(whole.len() - from)]);
            }
        }
        let (ok, entries, offsets) = list(tree, ino, 0);
        // (a directory read in several replies: the next starts at the
        // offset of the last entry given)
        let skip = reads.skip.min(entries.len());
        if ok && entries.len() < NAMES && skip > 0 {
            let (ok_rest, rest, _) = list(tree, ino, offsets[skip - 1]);
            assert!(ok_rest);
            assert_eq!(rest, entries[skip..]);
        }
        // (and an offset that was never given)
        for offset in [reads.offset, u64::MAX] {
            let _ = list(tree, ino, offset);
        }
        for (child, kind, name) in entries {
            todo.push(child);
            let found = tree.lookup(ino, &String::from_utf8_lossy(&name));
            if written {
                assert!(ok);
                let dir = attr.as_ref().map(|a| format!("{:?}", a.kind));
                assert_eq!(dir.as_deref(), Some("Directory"));
                assert_eq!(
                    tree.attr(child).map(|a| format!("{:?}", a.kind)),
                    Some(kind)
                );
                if std::str::from_utf8(&name).is_ok() {
                    assert_eq!(found, Some(child), "{}", name.escape_ascii());
                }
            }
        }
    }
}

/// Every node of the view the engine reads of the layers, and what it reads
/// of it.  `slots` is the number of places of an inode in the images: a
/// path of more directories than that goes round in a circle, which a walk
/// of a container's files would never leave.
fn walk_view(view: &ImageView, slots: usize) {
    let mut todo = vec![(VIEW_ROOT, 0)];
    let mut n = 0;
    while let Some((id, depth)) = todo.pop() {
        n += 1;
        if n > NODES {
            break;
        }
        assert!(depth <= slots, "the view goes round in a circle");
        if let Some(node) = view.node(id) {
            if let Some(Ok(mut file)) = view.open_content(&node) {
                let _ = file.read_to_end(&mut Vec::new());
            }
            let _ = view.resolve_following(&node.entry.name);
        }
        let children = view.children(id).into_iter().flatten().take(NAMES);
        todo.extend(children.map(|(_, c)| (c, depth + 1)));
    }
    let _ = view.resolve_following("usr/bin/sh/../../etc/x");
}

/// A file of `bytes` with no name, to map as the FUSE file system maps an
/// image.
fn memfd(bytes: &[u8]) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::FileExt;
    let flags = rustix::fs::MemfdFlags::CLOEXEC;
    let file = std::fs::File::from(rustix::fs::memfd_create("fuzz", flags)?);
    file.write_all_at(bytes, 0)?;
    Ok(file)
}

fn layer(bytes: &[u8], file: bool) -> Option<Layer> {
    let layer = if file {
        Layer::of_checked_file(memfd(bytes).ok()?, "fuzz".as_ref()).ok()
    } else {
        Layer::open(Box::new(bytes.to_vec())).ok()
    }?;
    assert_written_superblock(bytes);
    Some(layer)
}

/// An image that opens has the superblock the writer makes: its magic,
/// blocks of 4096 bytes, inodes and shared attributes from block 0.
fn assert_written_superblock(image: &[u8]) {
    let sb = &image[1024..1152];
    assert_eq!(sb[..4], 0xE0F5_E1E2u32.to_le_bytes());
    assert_eq!(sb[12], 12);
    assert_eq!(sb[40..48], [0; 8]);
}

/// The layers of `images` served and read: with and without the indexes,
/// with the stubs of every layer or of the lowest only, mapped from a file
/// or from memory, and as the view of the engine.
fn read_stack(images: &[&[u8]], indexes: &[&[u8]], reads: Reads, written: bool) {
    let layers =
        |file: bool| -> Option<Vec<Layer>> { images.iter().map(|i| layer(i, file)).collect() };
    for (userxattr, stubs, file) in [(false, Stubs::Every, false), (true, Stubs::Lowest, true)] {
        let Some(layers) = layers(file) else {
            return;
        };
        let indexes: Vec<Index> = indexes
            .iter()
            .filter_map(|i| Index::from_bytes(Box::new(i.to_vec())).ok())
            .collect();
        let indexes = (!indexes.is_empty()).then_some(indexes);
        walk_tree(
            &Layers::new(layers, indexes, userxattr, stubs),
            reads,
            written,
        );
    }
    let slots = images.iter().map(|i| i.len() / 32).sum();
    for file in [false, true] {
        if let Some(layers) = layers(file) {
            walk_view(&ImageView::new(layers), slots);
        }
    }
}

const INDEX_MAGIC: &[u8] = b"SHIDX002";

/// The images and the indexes in `data`: an image starts at a block that
/// has a superblock, the indexes after the images start at a block with
/// their magic, and each index after the first at its magic.
fn parts(data: &[u8]) -> (Vec<&[u8]>, Vec<&[u8]>) {
    let magic = 0xE0F5_E1E2u32.to_le_bytes();
    let blocks = || (0..data.len()).step_by(4096);
    let end = blocks()
        .find(|&b| data[b..].starts_with(INDEX_MAGIC))
        .unwrap_or(data.len());
    let mut starts: Vec<usize> = blocks()
        .skip(1)
        .take_while(|&b| b < end)
        .filter(|&b| data.get(b + 1024..b + 1028) == Some(&magic[..]))
        .take(2)
        .collect();
    starts.insert(0, 0);
    starts.push(end);
    let images = starts.windows(2).map(|w| &data[w[0]..w[1]]).collect();
    let mut at: Vec<usize> = (end..data.len())
        .filter(|&i| data[i..].starts_with(INDEX_MAGIC))
        .take(3)
        .collect();
    at.push(data.len());
    let indexes = at.windows(2).map(|w| &data[w[0]..w[1]]).collect();
    (images, indexes)
}

/// The EROFS images of the layers of an image (one to three, the lowest
/// first; one alone is stacked twice), then maybe the indexes of their
/// files: served as a tree and read as the view of the image.  The last
/// bytes say where to read.
pub(super) fn erofs_layer(data: &[u8]) {
    let (mut images, indexes) = parts(data);
    if images.len() == 1 {
        images.push(images[0]);
    }
    let tail = |n: usize| data.len().checked_sub(n).map_or(0, |i| data[i]);
    let reads = Reads {
        offset: u64::from(u16::from_le_bytes([tail(4), tail(3)])),
        len: usize::from(u16::from_le_bytes([tail(2), tail(1)])),
        skip: usize::from(tail(5)),
    };
    read_stack(&images, &indexes, reads, false);
}

/// The index of the stubs of a layer's files, as the data-only layer of an
/// image reads it: served as the directories of `data/`, each file looked
/// up by its name.
pub(super) fn erofs_index(data: &[u8]) {
    let Ok(index) = Index::from_bytes(Box::new(data.to_vec())) else {
        return;
    };
    for (digest, _) in index.files().take(NAMES) {
        if let Ok(d) = Digest::parse_fsverity(&digest) {
            let _ = index.find(&d);
        }
    }
    let reads = Reads {
        offset: 0,
        len: 1,
        skip: usize::from(data.last().copied().unwrap_or(0)),
    };
    let tree = Layers::new(Vec::new(), Some(vec![index]), false, Stubs::Every);
    walk_tree(&tree, reads, false);
}

/// The choices the input makes, a byte or two at a time; zeros past its
/// end.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&b, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        b
    }

    fn word(&mut self) -> u16 {
        u16::from_le_bytes([self.byte(), self.byte()])
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[usize::from(self.byte()) % of.len()]
    }
}

/// A component of a path: few, so that layers meet, with the whiteouts and
/// the opaque marker, and names at the limits.
fn component(input: &mut Input) -> String {
    let n = input.byte() % 20;
    let short = [
        "a",
        "b",
        "c",
        "usr",
        ".wh.a",
        ".wh.b",
        ".wh.usr",
        ".wh..wh..opq",
        "!",
        "-",
        "é",
        "a b",
        ".a",
        "..a",
        ".wh...",
        ".wh.",
    ];
    match n {
        16 => "l".repeat(255),
        17 => "l".repeat(256),
        18 => format!(".wh.{}", "w".repeat(251)),
        19 => ["..", ".", "", "n\0l"][usize::from(input.byte()) % 4].to_string(),
        n => short[usize::from(n)].to_string(),
    }
}

fn path(input: &mut Input) -> String {
    let depth = input.pick(&[1, 1, 1, 2, 2, 3, 4]);
    let parts: Vec<String> = (0..depth).map(|_| component(input)).collect();
    parts.join("/")
}

fn entry(name: String, t: TocEntryType) -> TocEntry {
    let mut e = TocEntry::new(name, t);
    e.mode = if t == TocEntryType::Dir { 0o755 } else { 0o644 };
    e
}

fn file(name: String, input: &mut Input, alg: Algorithm, held: bool) -> TocEntry {
    let mut e = entry(name, TocEntryType::Reg);
    let size = input.pick(&[0, 1, 5, 100, 3900, 4032, 4095, 4096, 4097, 9000, u64::MAX]);
    // (a file the image holds is written whole)
    e.size = if held { size.min(12_000) } else { size };
    let byte = input.pick(&[0, 1, 0x7f, 0xab, 0xff]);
    e.fsverity = Digest::fsverity(alg, &vec![byte; alg.len()]).ok();
    e.digest = e.fsverity.map(|d| d.to_string());
    e
}

fn xattrs(e: &mut TocEntry, input: &mut Input) {
    use base64::Engine;
    for _ in 0..input.pick(&[0, 0, 0, 1, 1, 2, 5]) {
        let long = format!("user.{}", "n".repeat(250));
        let name = input.pick(&[
            "user.k",
            "user.other",
            "security.capability",
            "security.selinux",
            "system.posix_acl_access",
            "system.posix_acl_default",
            "trusted.x",
            "trusted.overlay.redirect",
            "user.overlay.opaque",
            "noprefix",
            "user.",
            "long",
        ]);
        let name = if name == "long" { &long } else { name };
        let len = input.pick(&[0, 1, 3, 20, 4000, 4096, 60000]);
        let value = vec![input.byte(); len];
        e.xattrs.insert(
            name.to_string(),
            base64::engine::general_purpose::STANDARD.encode(value),
        );
    }
}

/// The entries of one layer, as a table of contents may have them, kept to
/// those a pull keeps (`pull::entry::from_toc`).
fn entries(input: &mut Input, held: bool) -> Vec<TocEntry> {
    let alg = input.pick(&[Algorithm::Sha256, Algorithm::Sha256, Algorithm::Sha512]);
    let mut out: Vec<TocEntry> = Vec::new();
    for _ in 0..input.byte() % 24 {
        let name = path(input);
        let mut e = match input.byte() % 12 {
            0 | 1 => entry(name, TocEntryType::Dir),
            2 => {
                let mut e = entry(name, TocEntryType::Symlink);
                e.link_name = Some(match input.byte() % 6 {
                    0 => "a".into(),
                    1 => "../../usr/a".into(),
                    2 => format!("/{}", path(input)),
                    3 => "t".repeat(4000),
                    4 => "t".repeat(4096),
                    _ => path(input),
                });
                e
            }
            3 => {
                let mut e = entry(name, TocEntryType::Hardlink);
                // (mostly a name the layer has)
                e.link_name = Some(match input.byte() {
                    b if b % 4 != 0 && !out.is_empty() => {
                        out[usize::from(b / 4) % out.len()].name.clone()
                    }
                    _ => path(input),
                });
                e
            }
            4 => {
                let mut e = entry(name, TocEntryType::Char);
                e.dev_major = Some(input.pick(&[0, 1, 4095, 4096]));
                e.dev_minor = Some(input.pick(&[0, 3, 1 << 19, 1 << 20]));
                e
            }
            5 => {
                let t = input.pick(&[TocEntryType::Block, TocEntryType::Fifo]);
                let mut e = entry(name, t);
                (e.dev_major, e.dev_minor) = (Some(8), Some(1));
                e
            }
            6 => {
                // a directory of many blocks
                let n = input.pick(&[20, 120, 400]);
                let pad = input.pick(&[1, 40, 250]);
                for i in 0..n {
                    let name = format!("{name}/{i:0pad$}");
                    out.push(entry(name, TocEntryType::Fifo));
                }
                continue;
            }
            _ => file(name, input, alg, held),
        };
        e.mode = input.pick(&[0o755, 0o644, 0o4711, 0]);
        e.uid = input.pick(&[0, 1000, u32::MAX]);
        e.gid = input.pick(&[0, 100, u32::MAX]);
        e.mod_time = input
            .pick(&[
                None,
                Some("2024-01-02T03:04:05.5+00:00"),
                Some("1969-12-31T23:59:59Z"),
                Some("9999-12-31T23:59:59Z"),
            ])
            .map(str::to_string);
        xattrs(&mut e, input);
        out.push(e);
    }
    out.into_iter()
        .filter_map(|e| velarx_content::pull::entry::from_toc(e, alg).ok())
        .collect()
}

/// The content of the file of `digest` that an image holds, at least as
/// long as the longest the entries say.
fn content(digest: &Digest) -> Vec<u8> {
    let first = digest.raw()[0];
    (0..12_000usize).map(|i| first ^ i as u8).collect()
}

/// The view of the images is the tree the tables of contents make.
fn same_as_tables(view: &ImageView, tree: &MergedTree) {
    let mut todo = vec![(VIEW_ROOT, velarx_fuse::ROOT)];
    let mut n = 0;
    while let Some((v, t)) = todo.pop() {
        n += 1;
        if n > NODES {
            break;
        }
        let e = view.node(v).expect("a node of the view").entry;
        let node = tree.node(t).expect("a node of the tree");
        let of = &node.entry;
        let kind = |t| match t {
            TocEntryType::Hardlink => TocEntryType::Reg,
            t => t,
        };
        assert_eq!(e.entry_type, kind(of.entry_type), "{}", e.name);
        assert_eq!(
            (e.mode, e.uid, e.gid, e.mtime()),
            (of.mode, of.uid, of.gid, of.mtime()),
            "{}",
            e.name
        );
        for (name, value) in &e.xattrs {
            assert_eq!(of.xattrs.get(name), Some(value), "{} {name}", e.name);
        }
        if e.entry_type == TocEntryType::Reg {
            assert_eq!(e.size, of.size, "{}", e.name);
            // (a file the image holds has no digest in it)
            if e.fsverity.is_some() {
                assert_eq!(e.fsverity, of.fsverity, "{}", e.name);
            }
        }
        if e.entry_type == TocEntryType::Symlink {
            assert_eq!(e.link_name, of.link_name, "{}", e.name);
        }
        if e.entry_type != TocEntryType::Dir {
            continue;
        }
        let children: BTreeMap<Vec<u8>, usize> = view
            .children(v)
            .expect("the entries of a directory")
            .into_iter()
            .map(|(name, id)| (velarx_base::filename::to_bytes(&name).into_owned(), id))
            .collect();
        assert!(
            children.keys().eq(node.children.keys()),
            "{}: {:?}, the tables {:?}",
            e.name,
            children.keys(),
            node.children.keys()
        );
        todo.extend(
            children
                .values()
                .copied()
                .zip(node.children.values().copied()),
        );
    }
}

/// Values a damaged field may have.
fn damage_value(input: &mut Input, nids: &[u64]) -> u64 {
    match input.byte() % 4 {
        0 => input.pick(&[
            0,
            1,
            4,
            12,
            4095,
            4096,
            4097,
            0xffff,
            u64::from(u32::MAX),
            1 << 40,
            1 << 62,
            u64::MAX,
        ]),
        1 => nids[usize::from(input.word()) % nids.len()],
        2 => u64::from(input.word()),
        _ => u64::from(input.byte()) << (input.byte() % 57),
    }
}

/// Change a field of an image: of an inode, of an entry that names one, of
/// the superblock, or bytes anywhere.
fn damage(image: &mut Vec<u8>, input: &mut Input) {
    // the inodes of the image, from its root by the entries
    let mut nids = Vec::new();
    if let Ok(layer) = Layer::open(Box::new(image.clone())) {
        nids.push(layer.root());
        let mut i = 0;
        while i < nids.len() && nids.len() < NAMES {
            let _ = layer.readdir(nids[i], &mut |child, _, _| {
                if !nids.contains(&child) {
                    nids.push(child);
                }
                nids.len() >= NAMES
            });
            i += 1;
        }
    }
    if nids.is_empty() {
        nids.push(0);
    }
    for _ in 0..1 + input.byte() % 8 {
        if image.is_empty() {
            return;
        }
        let kind = input.byte() % 8;
        let nid = nids[usize::from(input.byte()) % nids.len()];
        // (an entry of a damaged image names any nid)
        let inode = usize::try_from(nid)
            .ok()
            .filter(|&n| n < image.len() / 32)
            .map_or(0, |n| n * 32);
        let (at, width) = match kind {
            // format, attribute count, mode, size, `u`
            0 => (inode, 2),
            1 => (inode + 2, 2),
            2 => (inode + 4, 2),
            3 => (inode + 8, 8),
            4 => (inode + 16, 4),
            // what follows the inode: attributes, inline data
            5 => (
                inode + 64 + usize::from(input.word()) % 512,
                input.pick(&[1, 2, 4]),
            ),
            // an entry that names the inode: its nid, the offset of its
            // name or its type
            6 => {
                let found = image
                    .windows(8)
                    .enumerate()
                    .filter(|(i, w)| i % 4 == 0 && *w == nid.to_le_bytes())
                    .map(|(i, _)| i)
                    .nth(usize::from(input.byte() % 4));
                let Some(at) = found else { continue };
                input.pick(&[(at, 8), (at + 8, 2), (at + 10, 1)])
            }
            _ => match input.byte() % 3 {
                0 => {
                    // (the fields a reader refuses, and any other)
                    let field = input.pick(&[0, 12, 14, 40, 44]);
                    let any = usize::from(input.byte()) % 128;
                    let at = if input.byte().is_multiple_of(2) {
                        field
                    } else {
                        any
                    };
                    (1024 + at, input.pick(&[1, 2, 4, 8]))
                }
                1 => (usize::from(input.word()) % image.len(), 1),
                _ => {
                    image.truncate(usize::from(input.word()) % image.len());
                    continue;
                }
            },
        };
        let value = damage_value(input, &nids).to_le_bytes();
        if let Some(to) = image.get_mut(at..at.saturating_add(width)) {
            to.copy_from_slice(&value[..width]);
        }
    }
}

/// Layers the writer makes from tables of contents, as a pull makes them:
/// served and read as they are, where what is listed is found and the view
/// is the tree of the tables; then damaged, as a store without fs-verity may
/// have them.
pub(super) fn erofs_stack(data: &[u8]) {
    let input = &mut Input(data);
    let flags = input.byte();
    let threshold = input.pick(&[0, 0, -1, 100, 5000]);
    let reads = Reads {
        offset: u64::from(input.word()),
        len: usize::from(input.word()),
        skip: usize::from(input.byte()),
    };
    let open = |d: &Digest| memfd(&content(d));
    let inline = Inline {
        threshold,
        open: &open,
    };
    let (mut tables, mut images, mut indexes) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..1 + flags % 3 {
        let mut table = entries(input, threshold != 0);
        let (image, written) = loop {
            let mut image = Vec::new();
            match write_layer_image(&table, &inline, &mut image) {
                Ok(written) => break (image, written),
                // (the entries do not make a layer: those before do, or
                // fewer)
                Err(e) => {
                    assert!(!table.is_empty(), "no image of no entries: {e}");
                    table.truncate(table.len() / 2);
                }
            }
        };
        // what the image holds is where the writer says
        for x in &written.extents {
            let at = &image[x.offset as usize..][..x.size as usize];
            assert_eq!(at, &content(&x.digest)[..at.len()]);
        }
        tables.push(table);
        images.push(image);
        indexes.push(written.index);
    }
    if flags & 0x04 != 0 {
        indexes.clear();
    }
    fn slices(v: &[Vec<u8>]) -> Vec<&[u8]> {
        v.iter().map(Vec::as_slice).collect()
    }
    read_stack(&slices(&images), &slices(&indexes), reads, true);
    let tables: Vec<&[TocEntry]> = tables.iter().map(Vec::as_slice).collect();
    if let Ok(tree) = MergedTree::build_entries(&tables) {
        let layers = images
            .iter()
            .map(|i| layer(i, false))
            .collect::<Option<_>>();
        same_as_tables(
            &ImageView::new(layers.expect("a written image opens")),
            &tree,
        );
    }
    if flags & 0x08 == 0 {
        return;
    }
    for _ in 0..1 + input.byte() % 3 {
        let which = usize::from(input.byte());
        if which % 4 == 3 && !indexes.is_empty() {
            let index = &mut indexes[which / 4 % images.len()];
            let at = usize::from(input.word()) % (index.len() + 1);
            match input.byte() % 3 {
                0 => index.truncate(at),
                1 if at < index.len() => index[at] = input.byte(),
                _ => index.extend_from_within(at..),
            }
        } else {
            damage(&mut images[which / 4 % tables.len()], input);
        }
    }
    read_stack(&slices(&images), &slices(&indexes), reads, false);
}
