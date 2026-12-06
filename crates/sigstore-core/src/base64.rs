// SPDX-License-Identifier: Apache-2.0
//! Base64 of RFC 4648, 4 (the standard alphabet, with padding), strictly:
//! the text is exactly what `encode` makes of some bytes.  No whitespace,
//! no missing or extra padding, and the bits of the last symbol that carry
//! no data are zero, so one byte string has one text and one text has one
//! byte string.

/// The value of the base64 symbol `c`, or 64 when `c` is not one.
pub fn sextet(c: u8) -> u8 {
    if c < b'+' {
        64
    } else if c == b'+' {
        62
    } else if c < b'/' {
        64
    } else if c == b'/' {
        63
    } else if c < b'0' {
        64
    } else if c <= b'9' {
        c - b'0' + 52
    } else if c < b'A' {
        64
    } else if c <= b'Z' {
        c - b'A'
    } else if c < b'a' {
        64
    } else if c <= b'z' {
        c - b'a' + 26
    } else {
        64
    }
}

/// The base64 symbol of the value `v` (below 64; 64 and above give `=`).
pub fn symbol(v: u8) -> u8 {
    if v < 26 {
        b'A' + v
    } else if v < 52 {
        b'a' + (v - 26)
    } else if v < 62 {
        b'0' + (v - 52)
    } else if v == 62 {
        b'+'
    } else if v == 63 {
        b'/'
    } else {
        b'='
    }
}

/// The base64 text of `data`.
pub fn encode(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut out = Vec::new();
    let mut i = 0;
    while n - i >= 3 {
        let (x, y, z) = (data[i], data[i + 1], data[i + 2]);
        out.push(symbol(x / 4));
        out.push(symbol((x % 4) * 16 + y / 16));
        out.push(symbol((y % 16) * 4 + z / 64));
        out.push(symbol(z % 64));
        i += 3;
    }
    if n - i == 1 {
        let x = data[i];
        out.push(symbol(x / 4));
        out.push(symbol((x % 4) * 16));
        out.push(b'=');
        out.push(b'=');
    } else if n - i == 2 {
        let (x, y) = (data[i], data[i + 1]);
        out.push(symbol(x / 4));
        out.push(symbol((x % 4) * 16 + y / 16));
        out.push(symbol((y % 16) * 4));
        out.push(b'=');
    }
    out
}

/// Reads the four symbols of `input` at `i` (`i + 4` is at most its
/// length), the last four when `last`, and appends the bytes they stand
/// for to `out`; false, and `out` as it is, when they are not a canonical
/// group.
#[allow(clippy::manual_is_multiple_of)] // (`is_multiple_of` is a library call the proofs would model)
fn decode_group(input: &[u8], i: usize, last: bool, out: &mut Vec<u8>) -> bool {
    let a = sextet(input[i]);
    let b = sextet(input[i + 1]);
    let (c0, d0) = (input[i + 2], input[i + 3]);
    // how many of the last two symbols are padding (only in the last group)
    let pads = if last && d0 == b'=' {
        if c0 == b'=' {
            2
        } else {
            1
        }
    } else {
        0
    };
    if a >= 64 || b >= 64 {
        return false;
    }
    if pads == 2 {
        if b % 16 != 0 {
            return false;
        }
        out.push(a * 4 + b / 16);
        return true;
    }
    let c = sextet(c0);
    if c >= 64 {
        return false;
    }
    if pads == 1 {
        if c % 4 != 0 {
            return false;
        }
        out.push(a * 4 + b / 16);
        out.push((b % 16) * 16 + c / 4);
        return true;
    }
    let d = sextet(d0);
    if d >= 64 {
        return false;
    }
    out.push(a * 4 + b / 16);
    out.push((b % 16) * 16 + c / 4);
    out.push((c % 4) * 64 + d);
    true
}

/// The bytes of the base64 text `input`, or none when it is not the
/// canonical text of any bytes.
#[allow(clippy::manual_is_multiple_of)] // (as in `decode_group`)
pub fn decode(input: &[u8]) -> Option<Vec<u8>> {
    let n = input.len();
    if n % 4 != 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    let mut ok = true;
    while ok && i < n {
        ok = decode_group(input, i, i + 4 == n, &mut out);
        i += 4;
    }
    if ok {
        Some(out)
    } else {
        None
    }
}
