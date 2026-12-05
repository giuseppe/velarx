// SPDX-License-Identifier: Apache-2.0
//! The numbers of the metadata of a zstd:chunked layer.  They come from an
//! image nobody vouched for: the annotations `table-position` and
//! `manifest-position` (`offset:length:uncompressed[:type]`), the sizes of
//! the files of its table of contents, and the ranges of its chunks.  What
//! a pull does with them is decided here, on numbers: how a position is
//! read, which range of the blob is asked for the table and the tar-split
//! and whether one request holds both, whether the files fit the cap of the
//! layer, and how the ranges of the chunks are cut into requests.
//!
//! What stays in the shell: the annotations, the registry, the requests,
//! the digests, and the table itself.
//!
//! Written to be translated (tools/verify): plain integers and slices,
//! index loops, no closure, no iterator adapter, no return inside a loop.
//! That every function returns for every input, and what it accepts and
//! refuses, is proved in Lean (tools/verify/toc-core).

/// The most bytes fetched of a compressed table of contents or tar-split.
pub const MAX_METADATA_COMPRESSED: u64 = 64 * 1024 * 1024;
/// A table of contents and a tar-split are fetched in one request when no
/// more than this lies between them ...
pub const METADATA_GAP: u64 = 64 * 1024;
/// ... and the request is no larger than this.
pub const METADATA_TOGETHER: u64 = 8 * 1024 * 1024;
/// A request of the ranges of chunks carries at least this much, unless
/// the layer has less ...
pub const MIN_BATCH_BYTES: u64 = 2 * 1024 * 1024;
/// ... and a batch is closed when it has this much (a range is not cut).
pub const MAX_BATCH_BYTES: u64 = 32 * 1024 * 1024;

/// The `count` numbers of `s` (`count` at least 1): decimal digits only,
/// at least one in each, each at most the largest `u64`, joined by `:` with
/// nothing before, after or between.  Anything else, any bytes, is `None`.
#[allow(clippy::manual_range_contains)] // (`contains` is a library call the proofs would model)
pub fn parse_numbers(s: &[u8], count: usize) -> Option<Vec<u64>> {
    if count == 0 {
        return None;
    }
    // (the numbers before the one being read, the value of that one so
    // far, and whether it has a digit)
    let mut fields: Vec<u64> = Vec::new();
    let mut value = 0u64;
    let mut seen = false;
    let mut ok = true;
    let mut i = 0usize;
    while ok && i < s.len() {
        let byte = s[i];
        if byte == b':' {
            if seen && fields.len() < count - 1 {
                fields.push(value);
                value = 0;
                seen = false;
            } else {
                ok = false;
            }
        } else if byte >= b'0' && byte <= b'9' {
            let digit = (byte - b'0') as u64;
            // (`value * 10 + digit` fits in a `u64`)
            if value <= (u64::MAX - digit) / 10 {
                value = value * 10 + digit;
                seen = true;
            } else {
                ok = false;
            }
        } else {
            ok = false;
        }
        i += 1;
    }
    if ok && seen && fields.len() == count - 1 {
        fields.push(value);
        Some(fields)
    } else {
        None
    }
}

/// A range of the blob, `start..end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// The first byte of the range.
    pub start: u64,
    /// The place after the last byte of the range.
    pub end: u64,
}

/// The range of the blob that a table of contents or a tar-split at
/// `offset` of `length` bytes is fetched by: `offset..offset + length`,
/// if it has a byte, at most [`MAX_METADATA_COMPRESSED`], its end fits in
/// a `u64`, and it ends inside the blob of `blob` bytes (`None`: the size
/// of the blob is not known).
pub fn metadata_span(offset: u64, length: u64, blob: Option<u64>) -> Option<Span> {
    if length == 0 || length > MAX_METADATA_COMPRESSED {
        return None;
    }
    match offset.checked_add(length) {
        None => None,
        Some(end) => match blob {
            Some(size) if end > size => None,
            _ => Some(Span { start: offset, end }),
        },
    }
}

/// How the table of contents and the tar-split are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetch {
    /// They share a byte: a lie, nothing is asked.
    Overlap,
    /// Two requests, one for each.
    Apart,
    /// One request of `first.start..second.end`, the bytes between them
    /// read and dropped.
    Together,
}

/// How `first` and `second`, two ranges that `metadata_span` gave
/// (`first` the one that begins before the other), are fetched.
pub fn metadata_fetch(first: Span, second: Span) -> Fetch {
    if first.end > second.start {
        Fetch::Overlap
    } else if second.start - first.end <= METADATA_GAP
        && second.end.saturating_sub(first.start) <= METADATA_TOGETHER
    {
        Fetch::Together
    } else {
        Fetch::Apart
    }
}

/// Whether the sum of `sizes` fits in a `u64` and is at most `cap`.
pub fn sum_within(sizes: &[u64], cap: u64) -> bool {
    let mut sum = 0u64;
    let mut ok = true;
    let mut i = 0usize;
    while ok && i < sizes.len() {
        match sum.checked_add(sizes[i]) {
            Some(more) if more <= cap => sum = more,
            _ => ok = false,
        }
        i += 1;
    }
    ok
}

/// The bytes of `ranges`, all of them (the largest `u64` if more).  A range
/// that ends before it begins has none.
pub fn total_bytes(ranges: &[Span]) -> u64 {
    let mut total = 0u64;
    let mut i = 0usize;
    while i < ranges.len() {
        total = total.saturating_add(ranges[i].end.saturating_sub(ranges[i].start));
        i += 1;
    }
    total
}

/// The bytes a batch of requests aims for, when `total` bytes are fetched
/// by `concurrency` requests at once, each of two batches: `total` shared
/// out, but between [`MIN_BATCH_BYTES`] and [`MAX_BATCH_BYTES`].
pub fn batch_target(total: u64, concurrency: u64) -> u64 {
    let requests = if concurrency == 0 { 1 } else { concurrency };
    let share = total / requests / 2;
    #[allow(clippy::manual_clamp)] // (`clamp` is a library call the proofs would model)
    if share < MIN_BATCH_BYTES {
        MIN_BATCH_BYTES
    } else if share > MAX_BATCH_BYTES {
        MAX_BATCH_BYTES
    } else {
        share
    }
}

/// The digits of `v` in decimal.
fn digits(v: u64) -> usize {
    let mut rest = v;
    let mut n = 1usize;
    while rest >= 10 {
        rest /= 10;
        n += 1;
    }
    n
}

/// The bytes the range `r` adds to a `Range` header: `first-last,`.
fn item_len(r: Span) -> usize {
    digits(r.start) + digits(r.end.saturating_sub(1)) + 2
}

/// The bytes of a `Range` header before its first range: `bytes=`.
const HEADER_START: usize = 6;

/// Where the requests end, when the `ranges` (in the order they are
/// asked) are cut into batches.  A batch is closed before a range when it
/// has `target` bytes already, `per_request` ranges, or when the range
/// would make its header longer than `header_cap`; so the ends are the
/// index after the last range of each batch, in order, and the last is
/// `ranges.len()` (none if there are no ranges).
pub fn batch_ends(
    ranges: &[Span],
    target: u64,
    per_request: usize,
    header_cap: usize,
) -> Vec<usize> {
    let mut ends: Vec<usize> = Vec::new();
    // (the batch being made: how many ranges it has, its bytes and the
    // bytes of its header)
    let mut count = 0usize;
    let mut bytes = 0u64;
    let mut header = HEADER_START;
    let mut i = 0usize;
    while i < ranges.len() {
        let r = ranges[i];
        let item = item_len(r);
        if count > 0
            && (bytes >= target || count >= per_request || header.saturating_add(item) > header_cap)
        {
            ends.push(i);
            count = 0;
            bytes = 0;
            header = HEADER_START;
        }
        count += 1;
        header = header.saturating_add(item);
        bytes = bytes.saturating_add(r.end.saturating_sub(r.start));
        i += 1;
    }
    if !ranges.is_empty() {
        ends.push(ranges.len());
    }
    ends
}

#[cfg(test)]
mod tests;
