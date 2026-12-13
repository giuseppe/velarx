// SPDX-License-Identifier: Apache-2.0
//! The boundaries of the reader, on images made by hand.

use super::*;

fn put(img: &mut [u8], at: usize, bytes: &[u8]) {
    img[at..at + bytes.len()].copy_from_slice(bytes);
}

/// An image of `blocks` blocks with a superblock and no inode.
fn image(blocks: usize) -> Vec<u8> {
    let mut img = vec![0; blocks * BLOCK];
    put(&mut img, 1024, &0xE0F5_E1E2u32.to_le_bytes());
    img[1036] = 12;
    put(&mut img, 1038, &36u16.to_le_bytes());
    put(&mut img, 1040, &7u64.to_le_bytes());
    img
}

/// An extended inode record at slot `nid`.
fn record(img: &mut [u8], nid: usize, layout: u16, mode: u16, size: u64, u: u32) {
    let at = nid * SLOT;
    put(img, at, &(1 | (layout << 1)).to_le_bytes());
    put(img, at + 4, &mode.to_le_bytes());
    put(img, at + 8, &size.to_le_bytes());
    put(img, at + 16, &u.to_le_bytes());
}

/// An inode as if read, for the functions that take one.
fn node(layout: u16, size: u64, u: u32, tail: Span) -> Inode {
    Inode {
        mode: 0o100644,
        layout,
        size,
        u,
        uid: 0,
        gid: 0,
        mtime: 0,
        nsec: 0,
        nlink: 1,
        xattrs: Span { off: 0, len: 0 },
        tail,
    }
}

/// The block of a directory with these names, `len` bytes of it.
fn directory(names: &[&[u8]], len: usize) -> Vec<u8> {
    let mut block = vec![0; len];
    let mut at = 12 * names.len();
    for (k, name) in names.iter().enumerate() {
        put(&mut block, 12 * k, &(100 + k as u64).to_le_bytes());
        put(&mut block, 12 * k + 8, &(at as u16).to_le_bytes());
        block[12 * k + 10] = 1;
        put(&mut block, at, name);
        at += name.len();
    }
    block
}

fn span(off: usize, len: usize) -> Span {
    Span { off, len }
}

#[test]
fn the_superblock_is_the_one_the_writer_makes() {
    let good = image(1);
    assert_eq!(superblock(&good), Some(Super { root: 36, inos: 7 }));
    assert_eq!(superblock(&good[..1152]), Some(Super { root: 36, inos: 7 }));
    assert_eq!(superblock(&good[..1151]), None);
    assert_eq!(superblock(b""), None);
    // the magic, the block size, where the inodes and the shared attributes
    // start
    for (at, byte) in [(1024, 0), (1036, 9), (1036, 13), (1064, 1), (1068, 1)] {
        let mut bad = good.clone();
        bad[at] = byte;
        assert_eq!(superblock(&bad), None, "{at}");
    }
}

#[test]
fn an_inode_is_extended_and_whole() {
    let mut img = image(1);
    record(&mut img, 36, FLAT_INLINE, 0o100644, 5, 0);
    let got = inode(&img, 36).unwrap();
    assert_eq!((got.layout, got.size), (FLAT_INLINE, 5));
    assert_eq!((got.xattrs, got.tail), (span(1216, 0), span(1216, 5)));
    // a compact one, a layout the writer does not make
    for format in [FLAT_INLINE << 1, 1 | (1 << 1), 1 | (3 << 1), 1 | (6 << 1)] {
        put(&mut img, 1152, &format.to_le_bytes());
        assert_eq!(inode(&img, 36), None, "{format}");
    }
    // the last record that fits, and none past it
    record(&mut img, 126, FLAT_PLAIN, 0o100644, 0, 0);
    assert!(inode(&img, 126).is_some());
    record(&mut img, 127, FLAT_PLAIN, 0o100644, 0, 0);
    for nid in [127, 128, 129, 1 << 40, u64::MAX] {
        assert_eq!(inode(&img, nid), None, "{nid}");
    }
    // a tail that ends with the image, and one past it
    record(&mut img, 125, FLAT_INLINE, 0o100644, 32, 0);
    assert_eq!(inode(&img, 125).unwrap().tail, span(4064, 32));
    record(&mut img, 125, FLAT_INLINE, 0o100644, 33, 0);
    assert_eq!(inode(&img, 125), None);
}

#[test]
fn shared_attributes_are_refused() {
    let mut img = image(1);
    record(&mut img, 36, FLAT_PLAIN, 0o040755, 0, 0);
    put(&mut img, 1154, &3u16.to_le_bytes());
    let got = inode(&img, 36).unwrap();
    assert_eq!(got.xattrs, span(1228, 8));
    img[1220] = 1;
    assert_eq!(inode(&img, 36), None);
    // an area past the end
    img[1220] = 0;
    put(&mut img, 1154, &u16::MAX.to_le_bytes());
    assert_eq!(inode(&img, 36), None);
}

#[test]
fn the_attributes_follow_each_other() {
    let mut img = vec![0; 64];
    put(&mut img, 8, &[1, 6, 2, 0, b'a', b'x', b'y', 0, 0, 1, 0, 0]);
    let area = span(8, 12);
    let first = xattr_at(&img, area, 0).unwrap();
    assert_eq!(
        (first.index, first.name, first.value),
        (6, span(12, 1), span(13, 2))
    );
    assert_eq!(first.next, 8);
    let second = xattr_at(&img, area, first.next).unwrap();
    assert_eq!((second.index, second.name.len, second.next), (1, 0, 12));
    for pos in [9, 12, 13, usize::MAX] {
        assert_eq!(xattr_at(&img, area, pos), None, "{pos}");
    }
    // one that does not fit its area, an area that does not fit the image
    assert_eq!(xattr_at(&img, span(8, 7), 0), None);
    assert_eq!(xattr_at(&img, span(60, 5), 0), None);
    assert_eq!(xattr_at(&img, span(usize::MAX, 8), 0), None);
}

#[test]
fn the_entries_of_a_block() {
    let block = directory(&[b".", b"..", b"abc"], 64);
    let at = span(0, 64);
    assert_eq!(entry_count(&block, at), Some(3));
    let names: Vec<Span> = (0..3)
        .map(|i| entry(&block, at, 3, i).unwrap().name)
        .collect();
    assert_eq!(names, [span(36, 1), span(37, 2), span(39, 3)]);
    assert_eq!(entry(&block, at, 3, 2).unwrap().nid, 102);
    assert_eq!(entry(&block, at, 3, 3), None);
    // the last name ends at the end of the block when no NUL does
    assert_eq!(entry(&block, span(0, 42), 3, 2).unwrap().name, span(39, 3));
    assert_eq!(entry(&block, span(0, 40), 3, 2).unwrap().name, span(39, 1));
    assert_eq!(entry(&block, span(0, 39), 3, 2).unwrap().name, span(39, 0));
    assert_eq!(entry(&block, span(0, 38), 3, 2), None);
    // and at the first NUL
    let mut nul = block.clone();
    nul[40] = 0;
    assert_eq!(entry(&nul, at, 3, 2).unwrap().name, span(39, 1));
    // a name that ends before it begins or past the block
    for to in [35u16, 65] {
        let mut bad = block.clone();
        put(&mut bad, 20, &to.to_le_bytes());
        assert_eq!(entry(&bad, at, 3, 0), None, "{to}");
    }
    // a count the block has no room for, a block past the image
    assert_eq!(entry(&block, at, usize::MAX, usize::MAX - 1), None);
    assert_eq!(entry(&block, at, 9, 5), None);
    assert_eq!(entry(&block, span(1, 64), 3, 0), None);
    assert_eq!(entry_count(&block, span(1, 64)), None);
    assert_eq!(entry_count(&block, span(0, 11)), None);
    for first in [0u16, 13] {
        let mut bad = block.clone();
        put(&mut bad, 8, &first.to_le_bytes());
        assert_eq!(entry_count(&bad, at), None, "{first}");
    }
}

#[test]
fn the_blocks_of_a_directory_and_its_tail() {
    let none = span(0, 0);
    let len = 4 * BLOCK;
    let dir = node(FLAT_INLINE, 2 * 4096 + 10, 1, span(100, 10));
    assert_eq!(data_blocks(len, &dir), Some((1, 3)));
    assert_eq!(dir_block_count(len, &dir), Some(3));
    assert_eq!(dir_block_at(len, &dir, 0), Some(span(4096, 4096)));
    assert_eq!(dir_block_at(len, &dir, 1), Some(span(8192, 4096)));
    assert_eq!(dir_block_at(len, &dir, 2), Some(span(100, 10)));
    assert_eq!(dir_block_at(len, &dir, 3), None);
    assert_eq!(dir_block_at(len, &dir, u64::MAX), None);
    let plain = node(FLAT_PLAIN, 4097, 2, none);
    assert_eq!(data_blocks(len, &plain), Some((2, 4)));
    assert_eq!(dir_block_count(len, &plain), Some(2));
    assert_eq!(data_blocks(len - 1, &plain), None);
    assert_eq!(dir_block_count(len - 1, &plain), None);
    let huge = node(FLAT_PLAIN, u64::MAX, u32::MAX, none);
    assert_eq!(
        data_blocks(usize::MAX, &node(CHUNK_BASED, u64::MAX, 9, none)),
        Some((9, 9))
    );
    assert_eq!(data_blocks(len, &huge), None);
}

#[test]
fn where_a_held_file_is() {
    let len = 3 * BLOCK;
    let inline = node(FLAT_INLINE, 7, 0, span(200, 7));
    assert_eq!(held(len, &inline), Some(span(200, 7)));
    assert_eq!(held(206, &inline), None);
    assert_eq!(held(len, &node(FLAT_INLINE, 0, 0, span(200, 0))), None);
    assert_eq!(held(len, &node(FLAT_INLINE, 4096, 0, span(200, 7))), None);
    let none = span(0, 0);
    let plain = node(FLAT_PLAIN, 5000, 1, none);
    assert_eq!(held(len, &plain), Some(span(4096, 5000)));
    assert_eq!(held(len, &node(FLAT_PLAIN, 8193, 1, none)), None);
    assert_eq!(held(len, &node(FLAT_PLAIN, 0, 3, none)), Some(span(len, 0)));
    assert_eq!(held(len, &node(FLAT_PLAIN, 0, 4, none)), None);
    assert_eq!(held(len, &node(CHUNK_BASED, 5, 31, span(200, 4))), None);
    let mut dir = inline;
    dir.mode = 0o040755;
    assert_eq!(held(len, &dir), None);
}

#[test]
fn a_part_stays_in_its_span() {
    let s = span(10, 5);
    assert_eq!(clip(s, 0, 100), s);
    assert_eq!(clip(s, 2, 2), span(12, 2));
    assert_eq!(clip(s, 5, 1), span(15, 0));
    assert_eq!(clip(s, u64::MAX, usize::MAX), span(15, 0));
    assert_eq!(clip(span(usize::MAX, 5), 1, 1), span(usize::MAX, 0));
}

#[test]
fn the_target_of_a_link() {
    let len = 3 * BLOCK;
    let inline = node(FLAT_INLINE, 3, 0, span(200, 3));
    assert_eq!(link_target(len, &inline), Some(span(200, 3)));
    assert_eq!(link_target(202, &inline), None);
    let none = span(0, 0);
    assert_eq!(
        link_target(len, &node(FLAT_PLAIN, 4000, 2, none)),
        Some(span(8192, 4000))
    );
    assert_eq!(
        link_target(len, &node(FLAT_PLAIN, 5000, 1, none)),
        Some(span(4096, 4096))
    );
    assert_eq!(link_target(len, &node(FLAT_PLAIN, 0, 1, none)), None);
    assert_eq!(link_target(len, &node(FLAT_PLAIN, 10, 3, none)), None);
}

#[test]
fn a_name_is_found_in_its_block() {
    // two blocks of entries: `b`, `d` then `f`, `g`
    let mut img = directory(&[b"b", b"d"], BLOCK);
    img.extend(directory(&[b"f", b"g"], BLOCK));
    let dir = node(FLAT_PLAIN, 2 * 4096, 0, span(0, 0));
    for (name, nid) in [
        ("b", Some(100)),
        ("d", Some(101)),
        ("f", Some(100)),
        ("g", Some(101)),
    ] {
        assert_eq!(find(&img, &dir, name.as_bytes()), nid, "{name}");
    }
    for name in ["", "a", "bb", "c", "e", "h"] {
        assert_eq!(find(&img, &dir, name.as_bytes()), None, "{name}");
    }
}
