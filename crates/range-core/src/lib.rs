// SPDX-License-Identifier: Apache-2.0
//! What a pull checks of the answer to a request for several ranges of a
//! blob (`Range: bytes=a-b,c-d`).  The answer comes from a registry or
//! from whatever answers in its place, so every byte of it is read as the
//! bytes of a stranger: the `Content-Range` of a part, the boundary of a
//! `multipart/byteranges` body, the headers of each part, the delimiters
//! between parts.  The server must not be able to make the pull accept
//! other bytes than the ones it asked for, nor to make it panic, overflow
//! a number or buffer without a limit.
//!
//! Each function here is one decision of the parser of
//! `velarx_content::pull::ranges`, on slices and numbers: the shell holds
//! the buffers (`Bytes`), calls these, and does what they say.  What stays
//! in the shell: the buffers, the pieces handed out, the errors, the
//! registries remembered.
//!
//! Written to be translated (tools/verify): plain integers and slices,
//! index loops, no closure, no iterator adapter, no return inside a loop.
//! That each function returns for every input, and what it accepts, is
//! proved in Lean (tools/verify/range-core).  White space is the ASCII one
//! (space, tab, line feed, vertical tab, form feed, carriage return).

/// Longest header block of a part.
pub const MAX_PART_HEADERS: usize = 8192;

/// Bytes of preamble tolerated before the first boundary.
pub const MAX_PREAMBLE: usize = 4096;

/// `Range` header limits: ranges per request and the size of the value.
pub const MAX_RANGES_PER_REQUEST: usize = 64;
/// The most bytes the value of a `Range` header has.
pub const MAX_RANGE_HEADER: usize = 4096;

/// Longest boundary of a `multipart/byteranges` body.
pub const MAX_BOUNDARY: usize = 200;

fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == 11 || b == 12 || b == b'\r'
}

#[allow(
    clippy::manual_range_contains,
    reason = "`contains` is a library call the proofs would model"
)]
fn is_digit(b: u8) -> bool {
    b >= b'0' && b <= b'9'
}

/// An ASCII capital as the small letter, every other byte as it is.
#[allow(
    clippy::manual_range_contains,
    reason = "`contains` is a library call the proofs would model"
)]
fn lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

/// The first place of `from..to` that is not white space, or `to`.
fn skip_space(v: &[u8], from: usize, to: usize) -> usize {
    let mut i = from;
    while i < to && is_space(v[i]) {
        i += 1;
    }
    i
}

/// The first place of `from..to` that holds `byte`, or `to`.
fn find_byte(v: &[u8], from: usize, to: usize, byte: u8) -> usize {
    let mut i = from;
    while i < to && v[i] != byte {
        i += 1;
    }
    i
}

/// The first place of `from..to` that is white space or a `;`, or `to`.
fn token_end(v: &[u8], from: usize, to: usize) -> usize {
    let mut i = from;
    while i < to && !is_space(v[i]) && v[i] != b';' {
        i += 1;
    }
    i
}

/// The first place of `from..to` where a carriage return and a line feed
/// are, or `to`.
fn find_crlf(v: &[u8], from: usize, to: usize) -> usize {
    let mut i = from;
    while to - i >= 2 && !(v[i] == b'\r' && v[i + 1] == b'\n') {
        i += 1;
    }
    if to - i >= 2 {
        i
    } else {
        to
    }
}

/// Whether the bytes of `at..to` begin with `pat`; with `fold`, capitals
/// of the bytes are small letters first (`pat` is written in small ones).
fn begins(v: &[u8], at: usize, to: usize, pat: &[u8], fold: bool) -> bool {
    let n = pat.len();
    if to > v.len() || at > to || to - at < n {
        return false;
    }
    let mut j = 0;
    let mut same = true;
    while j < n && same {
        let b = if fold { lower(v[at + j]) } else { v[at + j] };
        if b != pat[j] {
            same = false;
        } else {
            j += 1;
        }
    }
    same
}

/// The digits of `v` from `from` (up to `to`): where they end, and the
/// number they make when it fits in 64 bits.
pub struct Digits {
    /// The place after the last digit (the place the run began at, when there is none).
    pub end: usize,
    /// The number has no more than 64 bits.
    pub fits: bool,
    /// The number the digits make (not meant when `fits` is false).
    pub value: u64,
}

/// The run of decimal digits at `from..to`.  `end` is where it stops
/// (`from` when there is none); `value` is the number the digits write,
/// without a sign, when `fits` says it is below 2^64.
fn digits(v: &[u8], from: usize, to: usize) -> Digits {
    let mut i = from;
    let mut value: u64 = 0;
    let mut fits = true;
    while i < to && is_digit(v[i]) {
        let d = u64::from(v[i] - b'0');
        if fits {
            if value > (u64::MAX - d) / 10 {
                fits = false;
            } else {
                value = value * 10 + d;
            }
        }
        i += 1;
    }
    Digits {
        end: i,
        fits,
        value,
    }
}

/// Whether `v[from..to]` is `*` or digits, and then only white space.
fn total_ok(v: &[u8], from: usize, to: usize) -> bool {
    let mut i = from;
    if i < to && v[i] == b'*' {
        i += 1;
    } else {
        let total = digits(v, i, to);
        if total.end == i {
            return false;
        }
        i = total.end;
    }
    skip_space(v, i, to) == to
}

/// `bytes A-B/T` or `bytes A-B/*` in `v[from..to]` as the half open range
/// `A..B + 1`.
///
/// White space may come before `bytes` and after it, around each number
/// and the `-` and the `/`, and at the end; the numbers are decimal digits
/// with no sign; `T` is digits or `*`.  `B` must not be below `A` and must
/// be below 2^64 - 1 (so that `B + 1` is a number).
fn content_range_in(v: &[u8], from: usize, to: usize) -> Option<(u64, u64)> {
    let mut i = skip_space(v, from, to);
    if !begins(v, i, to, b"bytes", false) {
        return None;
    }
    i = skip_space(v, i + 5, to);
    let a = digits(v, i, to);
    if a.end == i {
        return None;
    }
    i = skip_space(v, a.end, to);
    if i >= to || v[i] != b'-' {
        return None;
    }
    i = skip_space(v, i + 1, to);
    let b = digits(v, i, to);
    if b.end == i {
        return None;
    }
    i = skip_space(v, b.end, to);
    if i >= to || v[i] != b'/' {
        return None;
    }
    i = skip_space(v, i + 1, to);
    if !total_ok(v, i, to) {
        return None;
    }
    if !a.fits || !b.fits || a.value > b.value || b.value == u64::MAX {
        return None;
    }
    Some((a.value, b.value + 1))
}

/// The value of a `Content-Range` header: `bytes A-B/T` or `bytes A-B/*`
/// as the half open range `(A, B + 1)`, or `None` for any other text.
pub fn content_range(value: &[u8]) -> Option<(u64, u64)> {
    content_range_in(value, 0, value.len())
}

/// The boundary of a `multipart/byteranges` content type as the places
/// `(start, end)` of its bytes in `ct`, or `None`.
///
/// The type begins (after white space) with `multipart/byteranges`, in
/// any case; the first `boundary=` after it (in any case) is followed by
/// the value: between double quotes (up to the next one), or, with no
/// quote right after the `=`, after the white space, up to the next white
/// space or `;` or the end.  The value has at least one byte and at most
/// `MAX_BOUNDARY`.
pub fn boundary_of(ct: &[u8]) -> Option<(usize, usize)> {
    let len = ct.len();
    let at = skip_space(ct, 0, len);
    if !begins(ct, at, len, b"multipart/byteranges", true) {
        return None;
    }
    let mut p = at + 20;
    let mut found = false;
    while len - p >= 9 && !found {
        if begins(ct, p, len, b"boundary=", true) {
            found = true;
        } else {
            p += 1;
        }
    }
    if !found {
        return None;
    }
    let after = p + 9;
    let start;
    let end;
    if after < len && ct[after] == b'"' {
        start = after + 1;
        end = find_byte(ct, start, len, b'"');
        if end == len {
            return None;
        }
    } else {
        start = skip_space(ct, after, len);
        end = token_end(ct, start, len);
    }
    if end > start && end - start <= MAX_BOUNDARY {
        Some((start, end))
    } else {
        None
    }
}

/// The decimal digits of `n` appended to `out`.
fn push_decimal(out: &mut Vec<u8>, n: u64) {
    let mut unit: u64 = 1;
    while unit <= n / 10 {
        unit *= 10;
    }
    let mut rest = n;
    while unit > 0 {
        out.push(b'0' + (rest / unit) as u8);
        rest %= unit;
        unit /= 10;
    }
}

/// The value `bytes=` of a `Range` header, to which `add_range` appends
/// the ranges.
pub fn start_range_header(out: &mut Vec<u8>) {
    out.extend_from_slice(b"bytes=");
}

/// Appends the range `start..end` (as the bytes `start` to `end - 1`) to
/// the value of a `Range` header begun with `start_range_header`: `a-b`,
/// after a comma when it is not the first.  A range with no byte is not
/// appended: it answers `false`.
pub fn add_range(out: &mut Vec<u8>, start: u64, end: u64) -> bool {
    if start >= end {
        return false;
    }
    if out.len() > 6 {
        out.push(b',');
    }
    push_decimal(out, start);
    out.push(b'-');
    push_decimal(out, end - 1);
    true
}

/// How many bytes of `avail` to take for a stretch of `left` bytes: the
/// smaller of the two.
pub fn take_len(left: u64, avail: usize) -> usize {
    if left < avail as u64 {
        left as usize
    } else {
        avail
    }
}

/// Whether `i` is the beginning of `v` or a carriage return and a line
/// feed are just before it.
fn at_line_start(v: &[u8], i: usize) -> bool {
    i == 0 || (i >= 2 && i <= v.len() && v[i - 2] == b'\r' && v[i - 1] == b'\n')
}

/// What the preamble of a body, before the first boundary, says.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Preamble {
    /// The first boundary ends at this place of what was read.
    Found(usize),
    /// Read more.
    Need,
    /// More than the preamble may be, and no boundary.
    TooLong,
}

/// Looks for the first boundary in what was read of the preamble: `probe`
/// (`--boundary`) at the very beginning or after a carriage return and a
/// line feed.  With none, `Need` while what was read is at most
/// `MAX_PREAMBLE` bytes and the length of the probe, `TooLong` after.
pub fn preamble_step(scratch: &[u8], probe: &[u8]) -> Preamble {
    let len = scratch.len();
    let n = probe.len();
    let mut i = 0;
    let mut found = false;
    while n <= len && i <= len - n && !found {
        if at_line_start(scratch, i) && begins(scratch, i, len, probe, false) {
            found = true;
        } else {
            i += 1;
        }
    }
    if found {
        Preamble::Found(i + n)
    } else if len > MAX_PREAMBLE && len - MAX_PREAMBLE > n {
        Preamble::TooLong
    } else {
        Preamble::Need
    }
}

/// What the headers of a part, after a boundary, say.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Block {
    /// The header block is the bytes before this place; the four bytes
    /// there end it (a blank line).
    Found(usize),
    /// Read more.
    Need,
    /// More than a header block may be.
    TooLong,
}

/// Looks for the end of the header block (the first blank line) in what
/// was read: a block of more than `MAX_PART_HEADERS` bytes, found or not,
/// is `TooLong`.
pub fn block_step(scratch: &[u8]) -> Block {
    let len = scratch.len();
    let mut i = 0;
    let mut found = false;
    while len >= 4 && i <= len - 4 && !found {
        if scratch[i] == b'\r'
            && scratch[i + 1] == b'\n'
            && scratch[i + 2] == b'\r'
            && scratch[i + 3] == b'\n'
        {
            found = true;
        } else {
            i += 1;
        }
    }
    if found {
        if i > MAX_PART_HEADERS {
            Block::TooLong
        } else {
            Block::Found(i)
        }
    } else if len > MAX_PART_HEADERS {
        Block::TooLong
    } else {
        Block::Need
    }
}

/// The range of the `Content-Range` header of a block of headers (lines
/// ended by a carriage return and a line feed): the last line whose name
/// is `content-range`, in any case and with white space around, decides;
/// its value must be one `content_range` accepts.
pub fn part_range(block: &[u8]) -> Option<(u64, u64)> {
    let len = block.len();
    let mut found = None;
    let mut line = 0;
    let mut more = true;
    while more {
        let end = find_crlf(block, line, len);
        let colon = find_byte(block, line, end, b':');
        if colon < end {
            let name_start = skip_space(block, line, colon);
            let mut name_end = colon;
            while name_end > name_start && is_space(block[name_end - 1]) {
                name_end -= 1;
            }
            if name_end - name_start == 13
                && begins(block, name_start, name_end, b"content-range", true)
            {
                found = content_range_in(block, colon + 1, end);
            }
        }
        if end < len {
            line = end + 2;
        } else {
            more = false;
        }
    }
    found
}

/// What the headers of a part say of the part.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Part {
    /// No valid `Content-Range`.
    NoRange,
    /// There is no range left that was asked.
    Extra,
    /// It is these bytes (start, end), not the ones asked.
    Wrong(u64, u64),
    /// It is the range asked, of this many bytes.
    Accepted(u64),
}

/// Judges the headers of a part against `want`, the range asked at this
/// place of the request (`None` when all were served): the part is
/// accepted only when its range is exactly that one (and has a byte).
pub fn open_part(block: &[u8], want: Option<(u64, u64)>) -> Part {
    match part_range(block) {
        None => Part::NoRange,
        Some((start, end)) => match want {
            None => Part::Extra,
            Some((want_start, want_end)) => {
                if start == want_start && end == want_end && start < end {
                    Part::Accepted(end - start)
                } else {
                    Part::Wrong(start, end)
                }
            }
        },
    }
}

/// A step through the data of a part.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct Body {
    /// How many of the bytes at hand belong to the part.
    pub take: usize,
    /// Where the next byte of the part is in the blob.
    pub offset: u64,
    /// How many bytes of the part are left.
    pub left: u64,
}

/// Takes from `avail` bytes at hand what a part of `left` bytes still
/// needs, the first of which is at `offset` of the blob.  `offset + left`
/// is the end of the range of the part, which is a number.
pub fn body_step(offset: u64, left: u64, avail: usize) -> Body {
    let take = take_len(left, avail);
    Body {
        take,
        offset: offset + take as u64,
        left: left - take as u64,
    }
}

/// How many of `avail` bytes to take to complete the `have` bytes read of
/// what follows the data of a part: `delimiter` (the length of
/// `\r\n--boundary`) and two more.
pub fn delimiter_take(have: usize, delimiter: usize, avail: usize) -> usize {
    if have < delimiter {
        let gap = delimiter - have;
        if avail <= gap {
            avail
        } else if avail - gap >= 2 {
            gap + 2
        } else {
            avail
        }
    } else if have - delimiter < 2 {
        let missing = 2 - (have - delimiter);
        if avail < missing {
            avail
        } else {
            missing
        }
    } else {
        0
    }
}

/// What follows the delimiter of a part.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Tail {
    /// `--`: the last part was the one before.
    Done,
    /// A carriage return and a line feed: the headers of a part follow.
    Next,
    /// Anything else.
    Bad,
}

/// Judges the `delimiter` and the two bytes after it, all read: `Done`
/// for `delimiter--`, `Next` for `delimiter` and a carriage return and a
/// line feed, `Bad` for any other bytes.
pub fn delimiter_tail(scratch: &[u8], delimiter: &[u8]) -> Tail {
    let n = delimiter.len();
    if scratch.len() < 2 || scratch.len() - 2 != n || !begins(scratch, 0, n, delimiter, false) {
        return Tail::Bad;
    }
    let first = scratch[n];
    let second = scratch[n + 1];
    if first == b'-' {
        if second == b'-' {
            Tail::Done
        } else {
            Tail::Bad
        }
    } else if first == b'\r' {
        if second == b'\n' {
            Tail::Next
        } else {
            Tail::Bad
        }
    } else {
        Tail::Bad
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(ranges: &[(u64, u64)]) -> String {
        let mut out = Vec::new();
        start_range_header(&mut out);
        for (s, e) in ranges {
            add_range(&mut out, *s, *e);
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn content_range_accepts_its_grammar() {
        let v = |s: &str| content_range(s.as_bytes());
        assert_eq!(v("bytes 5-9/100"), Some((5, 10)));
        assert_eq!(v("bytes 5-9/*"), Some((5, 10)));
        assert_eq!(v("  bytes   0 - 0 / 7  "), Some((0, 1)));
        assert_eq!(v("bytes0-0/0"), Some((0, 1)));
        assert_eq!(v("bytes 007-0010/1"), Some((7, 11)));
        assert_eq!(v("bytes 0-18446744073709551614/*"), Some((0, u64::MAX)));
    }

    #[test]
    fn content_range_refuses_the_rest() {
        let v = |s: &str| content_range(s.as_bytes());
        for bad in [
            "",
            "bytes",
            "bytes 9-5/100",
            "items 1-2/3",
            "Bytes 1-2/3",
            "bytes +1-2/3",
            "bytes -1-2/3",
            "bytes 1-2",
            "bytes 1-2/",
            "bytes 1-2/x",
            "bytes 1-2/3 4",
            "bytes 1--2/3",
            "bytes 1 2/3",
            "bytes 0-18446744073709551615/*",
            "bytes 0-18446744073709551616/*",
            "bytes 18446744073709551616-18446744073709551617/*",
            "bytes 1-2/3\u{a0}",
            "bytes \u{ff}1-2/3",
        ] {
            assert_eq!(v(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn boundaries() {
        let v = |s: &str| boundary_of(s.as_bytes()).map(|(a, b)| s[a..b].to_string());
        assert_eq!(
            v("multipart/byteranges; boundary=abc123").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            v(" MultiPart/ByteRanges;Boundary=\"a b\";x=1").as_deref(),
            Some("a b")
        );
        assert_eq!(
            v("multipart/byteranges; boundary= tok ; x").as_deref(),
            Some("tok")
        );
        assert_eq!(v("multipart/byteranges; boundary=\"open"), None);
        assert_eq!(v("multipart/byteranges; boundary=\"\""), None);
        assert_eq!(v("multipart/byteranges; boundary="), None);
        assert_eq!(v("multipart/byteranges; boundary= ;x"), None);
        assert_eq!(v("multipart/byteranges"), None);
        assert_eq!(v("multipart/mixed; boundary=x"), None);
        assert_eq!(v("application/octet-stream"), None);
        let long = format!(
            "multipart/byteranges; boundary={}",
            "x".repeat(MAX_BOUNDARY)
        );
        assert!(v(&long).is_some());
        assert_eq!(v(&format!("{long}x")), None);
    }

    #[test]
    fn the_range_header() {
        assert_eq!(header(&[]), "bytes=");
        assert_eq!(header(&[(0, 10), (20, 21)]), "bytes=0-9,20-20");
        assert_eq!(header(&[(5, 5), (7, 8), (9, 3)]), "bytes=7-7");
        assert_eq!(header(&[(0, u64::MAX)]), "bytes=0-18446744073709551614");
        assert_eq!(header(&[(1, 2)]), "bytes=1-1");
    }

    #[test]
    fn the_steps_of_a_part() {
        assert_eq!(take_len(5, 3), 3);
        assert_eq!(take_len(3, 5), 3);
        assert_eq!(take_len(0, 5), 0);
        assert_eq!(take_len(u64::MAX, usize::MAX), usize::MAX);
        let b = body_step(100, 10, 4);
        assert_eq!((b.take, b.offset, b.left), (4, 104, 6));
        let b = body_step(u64::MAX - 3, 3, 9);
        assert_eq!((b.take, b.offset, b.left), (3, u64::MAX, 0));
        for have in 0..16usize {
            for avail in 0..16usize {
                let need: usize = 12 + 2;
                assert_eq!(
                    delimiter_take(have, 12, avail),
                    need.saturating_sub(have).min(avail)
                );
            }
        }
    }

    #[test]
    fn delimiters_and_tails() {
        let d = b"\r\n--B";
        assert_eq!(delimiter_tail(b"\r\n--B--", d), Tail::Done);
        assert_eq!(delimiter_tail(b"\r\n--B\r\n", d), Tail::Next);
        assert_eq!(delimiter_tail(b"\r\n--B-\n", d), Tail::Bad);
        assert_eq!(delimiter_tail(b"\r\n--C--", d), Tail::Bad);
        assert_eq!(delimiter_tail(b"\r\n--B-", d), Tail::Bad);
        assert_eq!(delimiter_tail(b"", d), Tail::Bad);
    }

    #[test]
    fn preamble_and_blocks() {
        assert_eq!(preamble_step(b"--B\r\n", b"--B"), Preamble::Found(3));
        assert_eq!(preamble_step(b"hello\r\n--B", b"--B"), Preamble::Found(10));
        assert_eq!(preamble_step(b"hello--B", b"--B"), Preamble::Need);
        assert_eq!(preamble_step(b"", b"--B"), Preamble::Need);
        let long = vec![b'x'; MAX_PREAMBLE + 3];
        assert_eq!(preamble_step(&long, b"--B"), Preamble::Need);
        let longer = vec![b'x'; MAX_PREAMBLE + 4];
        assert_eq!(preamble_step(&longer, b"--B"), Preamble::TooLong);
        assert_eq!(block_step(b"\r\nA: b\r\n\r\nrest"), Block::Found(6));
        assert_eq!(block_step(b"\r\r\n\n"), Block::Need);
        assert_eq!(block_step(&vec![b'x'; MAX_PART_HEADERS]), Block::Need);
        assert_eq!(
            block_step(&vec![b'x'; MAX_PART_HEADERS + 1]),
            Block::TooLong
        );
        let mut big = vec![b'x'; MAX_PART_HEADERS + 1];
        big.extend_from_slice(b"\r\n\r\n");
        assert_eq!(block_step(&big), Block::TooLong);
    }

    #[test]
    fn the_headers_of_a_part() {
        let want = Some((10, 15));
        let open = |b: &str, w| open_part(b.as_bytes(), w);
        assert_eq!(
            open(
                "\r\nContent-Type: x\r\nContent-Range: bytes 10-14/100",
                want
            ),
            Part::Accepted(5)
        );
        assert_eq!(
            open("\r\n content-range :bytes 10-14/*\r\n", want),
            Part::Accepted(5)
        );
        assert_eq!(
            open("\r\nContent-Range: bytes 10-15/100", want),
            Part::Wrong(10, 16)
        );
        assert_eq!(
            open("\r\nContent-Range: bytes 10-14/100", None),
            Part::Extra
        );
        assert_eq!(open("\r\nContent-Type: x", want), Part::NoRange);
        assert_eq!(open("", want), Part::NoRange);
        // the last Content-Range decides, even when it is not valid
        assert_eq!(
            open(
                "Content-Range: bytes 10-14/9\r\nContent-Range: nonsense",
                want
            ),
            Part::NoRange
        );
        assert_eq!(
            open(
                "Content-Range: nonsense\r\nContent-Range: bytes 10-14/9",
                want
            ),
            Part::Accepted(5)
        );
    }

    /// No panic for any text over an alphabet that makes every branch.
    #[test]
    fn no_panic_on_small_texts() {
        let alphabet: &[&[u8]] = &[
            b"bytes",
            b" ",
            b"\r\n",
            b"-",
            b"/",
            b"*",
            b"1",
            b"9",
            b"0",
            b";",
            b"\"",
            b"boundary=",
            b"multipart/byteranges",
            b":",
            b"content-range",
            b"\xff",
        ];
        let mut texts: Vec<Vec<u8>> = vec![Vec::new()];
        for _ in 0..4 {
            let mut next = Vec::new();
            for t in &texts {
                for a in alphabet {
                    let mut t = t.clone();
                    t.extend_from_slice(a);
                    next.push(t);
                }
            }
            texts.extend(next);
            texts.truncate(60_000);
        }
        for t in &texts {
            let _ = content_range(t);
            if let Some((s, e)) = boundary_of(t) {
                assert!(s < e && e <= t.len() && e - s <= MAX_BOUNDARY);
            }
            let _ = part_range(t);
            let _ = block_step(t);
            let _ = preamble_step(t, b"--B");
            let _ = delimiter_tail(t, b"\r\n--B");
        }
    }
}
