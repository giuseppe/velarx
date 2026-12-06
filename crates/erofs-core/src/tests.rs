// SPDX-License-Identifier: Apache-2.0
//! The functions on chosen numbers: the ends of each range, and the numbers
//! that would overflow.

use super::*;

#[test]
fn align_up_is_the_next_multiple() {
    assert_eq!(align_up(0, 32), Some(0));
    assert_eq!(align_up(1, 32), Some(32));
    assert_eq!(align_up(32, 32), Some(32));
    assert_eq!(align_up(33, 32), Some(64));
    assert_eq!(align_up(5, 0), None);
    assert_eq!(align_up(usize::MAX, 4096), None);
    assert_eq!(align_up(usize::MAX, 1), Some(usize::MAX));
    for x in 0..300 {
        let y = align_up(x, 7).unwrap();
        assert!(y >= x && y % 7 == 0 && y - x < 7);
    }
}

#[test]
fn blocks_of_rounds_up() {
    assert_eq!(blocks_of(0), Some(0));
    assert_eq!(blocks_of(1), Some(1));
    assert_eq!(blocks_of(4096), Some(1));
    assert_eq!(blocks_of(4097), Some(2));
    assert_eq!(blocks_of(u64::MAX), Some((u64::MAX / 4096 + 1) as usize));
}

#[test]
fn the_inode_block_holds_the_record() {
    assert!(fits_in_block(0, 0));
    assert!(fits_in_block(0, 4032));
    assert!(!fits_in_block(0, 4033));
    assert!(fits_in_block(100, 3932));
    assert!(!fits_in_block(100, 3933));
    assert!(!fits_in_block(4033, 0));
    assert!(!fits_in_block(usize::MAX, usize::MAX));
}

#[test]
fn shapes_of_the_edges() {
    let s = symlink_shape(4032, 0).unwrap();
    assert!(s.inline && s.tail == 4032 && s.blocks == 0);
    let s = symlink_shape(4033, 0).unwrap();
    assert!(!s.inline && s.tail == 0 && s.blocks == 1 && s.size == 4033);
    let s = symlink_shape(4096, 0).unwrap();
    assert!(!s.inline && s.blocks == 1);
    assert_eq!(symlink_shape(4097, 0), None);
    let s = file_shape(0, 0).unwrap();
    assert!(s.inline && s.tail == 0 && s.blocks == 0);
    let s = file_shape(4032, 0).unwrap();
    assert!(s.inline && s.tail == 4032);
    let s = file_shape(4033, 0).unwrap();
    assert!(!s.inline && s.blocks == 1);
    let s = file_shape(u64::MAX, 0).unwrap();
    assert!(!s.inline && s.size == u64::MAX && s.blocks == (u64::MAX / 4096 + 1) as usize);
    let s = dir_shape(1, 100, 0).unwrap();
    assert!(s.inline && s.size == 100 && s.tail == 100 && s.blocks == 0);
    let s = dir_shape(3, 4000, 100).unwrap();
    assert!(!s.inline && s.size == 2 * 4096 + 4000 && s.tail == 0 && s.blocks == 3);
    let s = dir_shape(3, 100, 100).unwrap();
    assert!(s.inline && s.size == 2 * 4096 + 100 && s.blocks == 2);
    assert_eq!(dir_shape(0, 0, 0), None);
    assert_eq!(dir_shape(usize::MAX, 0, 0), None);
}

#[test]
fn a_record_does_not_cross_a_block() {
    assert_eq!(place(0, 64), Some(Spot { offset: 0, end: 64 }));
    assert_eq!(
        place(1, 64),
        Some(Spot {
            offset: 32,
            end: 96
        })
    );
    // 4064 + 64 is past the block: the next block
    assert_eq!(
        place(4064, 64),
        Some(Spot {
            offset: 4096,
            end: 4160
        })
    );
    // the one that fills the block exactly stays
    assert_eq!(
        place(4032, 64),
        Some(Spot {
            offset: 4032,
            end: 4096
        })
    );
    // a record of more than a block is not moved
    assert_eq!(
        place(4064, 5000),
        Some(Spot {
            offset: 4064,
            end: 9064
        })
    );
    assert_eq!(place(usize::MAX, 1), None);
    assert_eq!(place(usize::MAX - 31, 64), None);
}

#[test]
fn the_data_begins_after_the_last_record() {
    assert_eq!(first_data_block(0), 0);
    assert_eq!(first_data_block(1), 1);
    assert_eq!(first_data_block(4096), 1);
    assert_eq!(first_data_block(4097), 2);
    assert_eq!(first_data_block(usize::MAX), usize::MAX / 4096 + 1);
}

#[test]
fn blocks_are_given_in_a_row() {
    let r = give_blocks(5, 3).unwrap();
    assert_eq!((r.blkaddr, r.next), (5, 8));
    let r = give_blocks(5, 0).unwrap();
    assert_eq!((r.blkaddr, r.next), (0, 5));
    assert_eq!(give_blocks(u32::MAX as usize, 1).unwrap().blkaddr, u32::MAX);
    assert_eq!(give_blocks(u32::MAX as usize + 1, 1), None);
    assert_eq!(give_blocks(1, usize::MAX), None);
    // no blocks, no address to give: whatever the number
    assert_eq!(give_blocks(usize::MAX, 0).unwrap().next, usize::MAX);
}

#[test]
fn the_image_has_a_block_at_least() {
    let s = image_size(0).unwrap();
    assert_eq!((s.blocks, s.bytes), (1, 4096));
    let s = image_size(7).unwrap();
    assert_eq!((s.blocks, s.bytes), (7, 7 * 4096));
    assert_eq!(image_size(u32::MAX as usize).unwrap().blocks, u32::MAX);
    assert_eq!(image_size(u32::MAX as usize + 1), None);
}

#[test]
fn nids_are_slots() {
    assert_eq!(nid_of(0), 0);
    assert_eq!(nid_of(1184), 37);
    assert_eq!(root_nid(65535 * 32), Some(65535));
    assert_eq!(root_nid(65536 * 32), None);
}

#[test]
fn an_attribute_is_padded_to_four() {
    assert_eq!(xattr_entry_len(0, 0), Some(4));
    assert_eq!(xattr_entry_len(1, 0), Some(8));
    assert_eq!(xattr_entry_len(1, 3), Some(8));
    assert_eq!(xattr_entry_len(1, 4), Some(12));
    assert_eq!(xattr_entry_len(255, 65535), Some(65796));
    assert_eq!(xattr_entry_len(256, 0), None);
    assert_eq!(xattr_entry_len(0, 65536), None);
    assert_eq!(xattr_icount(11), None);
    assert_eq!(xattr_icount(12), Some(1));
    assert_eq!(xattr_icount(12 + 8), Some(3));
    assert_eq!(xattr_icount(12 + 4 * 65534), Some(65535));
    assert_eq!(xattr_icount(12 + 4 * 65535), None);
}

#[test]
fn entries_fill_a_block_and_no_more() {
    // 12 + 4 = 16 bytes each: 256 of them make a block
    let lens = vec![4; 300];
    let b = dir_block(&lens, 0).unwrap();
    assert_eq!((b.end, b.bytes), (256, 4096));
    let b = dir_block(&lens, 256).unwrap();
    assert_eq!((b.end, b.bytes), (300, 44 * 16));
    // 15 entries of 267 bytes are 4005: the 16th would make 4272
    let lens = vec![
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    ];
    let b = dir_block(&lens, 0).unwrap();
    assert_eq!(b.end, 15);
    assert_eq!(b.bytes, 15 * 267);
    let lens = vec![255; 16];
    let b = dir_block(&lens, 0).unwrap();
    assert_eq!((b.end, b.bytes), (15, 15 * 267));
    // none, and one past the end
    assert_eq!(dir_block(&[], 0).map(|b| (b.end, b.bytes)), Some((0, 0)));
    assert_eq!(dir_block(&[1], 1).map(|b| (b.end, b.bytes)), Some((1, 0)));
    assert_eq!(dir_block(&[1, 256], 0), None);
    assert_eq!(dir_block(&[1, 256], 1), None);
    assert_eq!(dir_block(&[1, 256], 2).map(|b| b.end), Some(2));
}

#[test]
fn a_directory_of_any_names_is_cut_in_blocks_that_fit() {
    for n in [0usize, 1, 2, 17, 255, 256, 257, 1000] {
        for len in [0usize, 1, 100, 255] {
            let lens = vec![len; n];
            let (mut from, mut total) = (0, 0);
            loop {
                let b = dir_block(&lens, from).unwrap();
                assert!(b.bytes <= BLOCK);
                assert_eq!(b.bytes, (b.end - from) * (12 + len));
                assert!(from < b.end || n == 0);
                total += b.end - from;
                from = b.end;
                if from >= n {
                    break;
                }
            }
            assert_eq!(total, n);
        }
    }
}
