// SPDX-License-Identifier: Apache-2.0
//! The frame of a signature blob of lookaside storage: an OpenPGP message
//! as is, or a NUL, the name of the format, a newline and the bytes of the
//! format.

/// What the first bytes of a blob say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Head {
    /// No byte.
    Empty,
    /// The blob is an OpenPGP message, from its first byte.
    Message,
    /// A NUL, the name of the format (`bytes[1..k - 1]`), a newline
    /// (`bytes[k - 1]`); the bytes of the format are `bytes[k..]`.
    Framed(usize),
    /// A NUL and no newline after it.
    NoNewline,
    /// A first byte that begins neither.
    Unknown(u8),
}

/// Whether `b` is the first byte of a compressed data, one-pass signature
/// or signature packet (old or new format), the packets a signed message
/// begins with.
fn begins_message(b: u8) -> bool {
    if b < 0x3d {
        false
    } else if b == 0x3d {
        true
    } else if b < 0x88 {
        false
    } else if b <= 0x8B {
        true
    } else if b < 0x90 {
        false
    } else if b <= 0x92 {
        true
    } else if b < 0xA0 {
        false
    } else if b <= 0xA3 {
        true
    } else {
        b == 0xC2 || b == 0xC4 || b == 0xC8
    }
}

/// How `bytes` is framed.
#[allow(clippy::len_zero)] // (`is_empty` is a library call the proofs would model)
pub fn head(bytes: &[u8]) -> Head {
    if bytes.len() == 0 {
        return Head::Empty;
    }
    let first = bytes[0];
    if begins_message(first) {
        Head::Message
    } else if first == 0 {
        let mut i = 1;
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
        if i < bytes.len() {
            Head::Framed(i + 1)
        } else {
            Head::NoNewline
        }
    } else {
        Head::Unknown(first)
    }
}
