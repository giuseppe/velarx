// SPDX-License-Identifier: Apache-2.0
//! The rules of the crate checked on small worlds; the Lean proofs say the
//! same of every input.

use super::*;

/// What a position is, written with the standard library: `count` numbers
/// of decimal digits joined by `:`.
fn by_std(s: &[u8], count: usize) -> Option<Vec<u64>> {
    let text = std::str::from_utf8(s).ok()?;
    let parts: Vec<&str> = text.split(':').collect();
    if count == 0 || parts.len() != count {
        return None;
    }
    let mut v = Vec::new();
    for p in parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        v.push(p.parse().ok()?);
    }
    Some(v)
}

#[test]
fn a_position_is_read_as_the_standard_library_reads_it() {
    // every string of up to 6 bytes of the alphabet, with each count
    let alphabet = b"09:a+ -";
    let mut strings: Vec<Vec<u8>> = vec![Vec::new()];
    let mut from = 0;
    for _ in 0..6 {
        let to = strings.len();
        for k in from..to {
            for &c in alphabet {
                let mut s = strings[k].clone();
                s.push(c);
                strings.push(s);
            }
        }
        from = to;
    }
    for s in &strings {
        for count in 0..6 {
            assert_eq!(parse_numbers(s, count), by_std(s, count), "{s:?} {count}");
        }
    }
}

#[test]
fn a_position_has_the_numbers_of_a_u64_and_no_more() {
    let max = u64::MAX.to_string();
    let ok = format!("{max}:0:{max}:1");
    assert_eq!(
        parse_numbers(ok.as_bytes(), 4),
        Some(vec![u64::MAX, 0, u64::MAX, 1])
    );
    assert_eq!(parse_numbers(b"18446744073709551616", 1), None);
    assert_eq!(parse_numbers(b"18446744073709551619", 1), None);
    assert_eq!(
        parse_numbers(b"00000000000000000000000001", 1),
        Some(vec![1])
    );
    assert_eq!(parse_numbers(b"1:2:3", 3), Some(vec![1, 2, 3]));
    assert_eq!(parse_numbers(b"1:2:3:", 3), None);
    assert_eq!(parse_numbers(b":1:2:3", 3), None);
    assert_eq!(parse_numbers(b"1::3", 3), None);
    assert_eq!(parse_numbers(&[b'1', 0xff], 1), None);
}

#[test]
fn a_range_of_metadata_is_what_the_annotation_vouches_for() {
    let max = MAX_METADATA_COMPRESSED;
    let offsets = [0, 1, 100, u64::MAX - 1, u64::MAX];
    let lengths = [0, 1, 50, max - 1, max, max + 1, u64::MAX];
    let blobs = [None, Some(0), Some(100), Some(150), Some(u64::MAX)];
    for &o in &offsets {
        for &l in &lengths {
            for &b in &blobs {
                let want = match o.checked_add(l) {
                    Some(e) if l > 0 && l <= max && b.is_none_or(|s| e <= s) => {
                        Some(Span { start: o, end: e })
                    }
                    _ => None,
                };
                assert_eq!(metadata_span(o, l, b), want, "{o} {l} {b:?}");
            }
        }
    }
}

#[test]
fn two_ranges_of_metadata_are_one_request_when_they_are_close() {
    let s = |start, end| Span { start, end };
    assert_eq!(metadata_fetch(s(0, 10), s(5, 20)), Fetch::Overlap);
    assert_eq!(metadata_fetch(s(0, 10), s(10, 20)), Fetch::Together);
    assert_eq!(
        metadata_fetch(s(0, 10), s(10 + METADATA_GAP, 20 + METADATA_GAP)),
        Fetch::Together
    );
    assert_eq!(
        metadata_fetch(s(0, 10), s(11 + METADATA_GAP, 20 + METADATA_GAP)),
        Fetch::Apart
    );
    assert_eq!(
        metadata_fetch(s(0, 10), s(10, METADATA_TOGETHER + 1)),
        Fetch::Apart
    );
    assert_eq!(
        metadata_fetch(s(0, 10), s(10, METADATA_TOGETHER)),
        Fetch::Together
    );
}

#[test]
fn sizes_are_summed_without_overflow_and_within_the_cap() {
    assert!(sum_within(&[], 0));
    assert!(sum_within(&[1, 2, 3], 6));
    assert!(!sum_within(&[1, 2, 3], 5));
    assert!(!sum_within(&[u64::MAX, 1], u64::MAX));
    assert!(sum_within(&[u64::MAX, 0], u64::MAX));
    assert!(!sum_within(&[u64::MAX, u64::MAX], u64::MAX));
}

#[test]
fn the_target_of_a_batch_is_between_the_limits() {
    assert_eq!(batch_target(0, 0), MIN_BATCH_BYTES);
    assert_eq!(batch_target(u64::MAX, 4), MAX_BATCH_BYTES);
    assert_eq!(batch_target(u64::MAX, u64::MAX), MIN_BATCH_BYTES);
    assert_eq!(batch_target(80 * 1024 * 1024, 4), 10 * 1024 * 1024);
}

#[test]
fn ranges_are_cut_into_batches_in_order_and_each_range_once() {
    let r = |start, end| Span { start, end };
    assert!(batch_ends(&[], 10, 4, 100).is_empty());
    let ranges = [r(0, 6), r(10, 16), r(20, 26), r(30, 36), r(40, 46)];
    // the bytes of the batch so far reach the target before the third
    assert_eq!(batch_ends(&ranges, 10, 64, 4096), vec![2, 4, 5]);
    // at most two ranges a request
    assert_eq!(batch_ends(&ranges, u64::MAX, 2, 4096), vec![2, 4, 5]);
    // `bytes=0-5,10-15,` and one more of 6 is 22 bytes: too long for 21
    assert_eq!(batch_ends(&ranges, u64::MAX, 64, 21), vec![2, 4, 5]);
    // never an empty batch, even for a limit of 0
    assert_eq!(batch_ends(&ranges, 0, 0, 0), vec![1, 2, 3, 4, 5]);
    // ranges at the end of the numbers do not overflow
    let big = [r(0, u64::MAX), r(u64::MAX - 1, u64::MAX), r(0, 0)];
    assert_eq!(batch_ends(&big, u64::MAX, 64, usize::MAX), vec![1, 3]);
    assert_eq!(total_bytes(&big), u64::MAX);
}
