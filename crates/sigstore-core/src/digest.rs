// SPDX-License-Identifier: Apache-2.0
//! The shape of a digest `ALGO:HEX`, as a signature names the manifest it
//! signs.

/// The hash a digest names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// SHA-256 (`sha256:`).
    Sha256,
    /// SHA-384 (`sha384:`).
    Sha384,
    /// SHA-512 (`sha512:`).
    Sha512,
}

/// Whether `d` begins with `prefix`.
fn has_prefix(d: &[u8], prefix: &[u8]) -> bool {
    if d.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if d[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `b` is one of `0` to `9`, `a` to `f`.
fn is_lower_hex(b: u8) -> bool {
    if b < b'0' {
        false
    } else if b <= b'9' {
        true
    } else if b < b'a' {
        false
    } else {
        b <= b'f'
    }
}

/// Whether the bytes of `d` from `from` are `len` lower case hexadecimal
/// digits, and no more.
fn hex_tail(d: &[u8], from: usize, len: usize) -> bool {
    if d.len() - from != len {
        return false;
    }
    let mut i = from;
    while i < d.len() {
        if !is_lower_hex(d[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// The hash of `text` when it is `sha256:`, `sha384:` or `sha512:` and
/// the lower case hexadecimal digits of a hash of that size.
pub fn algorithm(text: &[u8]) -> Option<Algorithm> {
    let (kind, len) = if has_prefix(text, b"sha256:") {
        (Algorithm::Sha256, 64)
    } else if has_prefix(text, b"sha384:") {
        (Algorithm::Sha384, 96)
    } else if has_prefix(text, b"sha512:") {
        (Algorithm::Sha512, 128)
    } else {
        return None;
    };
    if hex_tail(text, 7, len) {
        Some(kind)
    } else {
        None
    }
}
