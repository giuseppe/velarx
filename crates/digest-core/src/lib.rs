// SPDX-License-Identifier: Apache-2.0
//! The grammar of a digest, `algorithm:hex`, for the one type that holds
//! one (`Digest` of velarx-types).  A digest comes from a registry, from an
//! image, from the database or from a user, and names a file of the store,
//! so what the text may hold is decided here, once, on bytes.
//!
//! The rules, for every byte string:
//!
//! 1. Every function returns, whatever the bytes.
//! 2. An OCI digest (`parse`) is accepted exactly when it is `sha256:` and
//!    64, or `sha512:` and 128, lower case hex digits `0-9a-f`: the
//!    algorithm is known, the `:` is the first one, the digits are of
//!    exactly the length of the algorithm and of no other byte (upper case,
//!    white space, a second `:` and non-ASCII bytes are refused).
//! 3. The text of an fs-verity digest (`parse_fsverity`) is
//!    `fsverity-sha256-12:` or `fsverity-sha512-12:` and the digits as above;
//!    the TOC form (`parse_toc_fsverity`) is `sha256-12:` or `sha512-12:`
//!    and the digits; a key (`parse_key`) is the fs-verity text when it
//!    begins with `fsverity-`, else an OCI digest.
//! 4. The digits alone (`from_hex`) are as above.  An image id (`from_id`) is 64 (sha256) or 128 (sha512) lower case hex
//!    digits and no algorithm; `is_hex_id` is any non-empty run of hex
//!    digits of either case.
//! 5. A refusal names its reason, and the first that applies: no `:`, a name
//!    the grammar does not know, the number of digits, a byte that is no
//!    digit.
//! 6. What is accepted is decoded into the first bytes of the output (as
//!    many as the algorithm has), and `encode` writes them back as the
//!    same lower case text: the two are inverse.
//!
//! The code is plain loops over indexes, so that Aeneas can translate it
//! (tools/verify): `while i < n && ok` over a flag, no `loop`, no return or
//! `?`, no closure, no iterator, no method of `str` or `String`.

/// The most bytes a digest has: the output arrays are this long.
pub const MAX_RAW: usize = 64;

/// The algorithms of the digests.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Alg {
    /// SHA-256: 32 bytes, 64 hex digits.
    Sha256,
    /// SHA-512: 64 bytes, 128 hex digits.
    Sha512,
}

/// What a digest is the digest of: the hash of the bytes, or the root of
/// the fs-verity Merkle tree of a file (blocks of 4096 bytes, no salt).
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Kind {
    /// The hash of the bytes themselves.
    Content,
    /// The root of the fs-verity Merkle tree of a file.
    FsVerity,
}

/// What a text was read as.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct Parsed {
    /// What the digest is the digest of.
    pub kind: Kind,
    /// The hash the digits are the output of.
    pub alg: Alg,
}

/// Why a text is no digest.  `digits` is where the hex digits begin in the
/// text (they run to its end), so the name before them is `text[..digits - 1]`.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Error {
    /// There is no `:`.
    NoAlgorithm,
    /// The name before the first `:`, `text[..n]`, is no algorithm.
    UnknownAlgorithm(usize),
    /// The name before the first `:`, `text[..n]`, is no fs-verity kind.
    UnknownKind(usize),
    /// The digits are `got` bytes, and the algorithm has `want`.
    Length {
        /// The algorithm the name says.
        alg: Alg,
        /// Where the digits begin in the text.
        digits: usize,
        /// How many bytes the digits are.
        got: usize,
        /// How many the algorithm has.
        want: usize,
    },
    /// A byte of the digits is not `0-9a-f`.
    NotHex {
        /// Where the digits begin in the text.
        digits: usize,
    },
    /// An id of this many bytes: not 64 or 128.
    IdLength(usize),
}

const SHA256: &[u8] = b"sha256";
const SHA512: &[u8] = b"sha512";
/// What the name of an fs-verity kind begins with, and ends with after the
/// algorithm (blocks of 1 << 12 bytes).
const FSVERITY: &[u8] = b"fsverity-";
const BLOCK_12: &[u8] = b"-12";
const NOTHING: &[u8] = b"";

/// The name of the algorithm in the text of a digest.
pub fn alg_name(alg: Alg) -> &'static [u8] {
    match alg {
        Alg::Sha256 => SHA256,
        Alg::Sha512 => SHA512,
    }
}

/// The length of a digest of the algorithm, in bytes.
pub fn alg_len(alg: Alg) -> usize {
    match alg {
        Alg::Sha256 => 32,
        Alg::Sha512 => 64,
    }
}

/// Whether `lit` is in `text` at `pos`.
fn has_at(text: &[u8], pos: usize, lit: &[u8]) -> bool {
    if pos > text.len() || text.len() - pos < lit.len() {
        return false;
    }
    let mut i = 0;
    let mut same = true;
    while i < lit.len() && same {
        same = text[pos + i] == lit[i];
        i += 1;
    }
    same
}

/// Whether `text[..end]` is `prefix`, `name` and `suffix`.
fn is_named(text: &[u8], end: usize, prefix: &[u8], name: &[u8], suffix: &[u8]) -> bool {
    has_at(text, 0, prefix)
        && has_at(text, prefix.len(), name)
        && has_at(text, prefix.len() + name.len(), suffix)
        && prefix.len() + name.len() + suffix.len() == end
}

/// The algorithm whose name, between `prefix` and `suffix`, is `text[..end]`.
fn alg_between(text: &[u8], end: usize, prefix: &[u8], suffix: &[u8]) -> Option<Alg> {
    if is_named(text, end, prefix, SHA256, suffix) {
        Some(Alg::Sha256)
    } else if is_named(text, end, prefix, SHA512, suffix) {
        Some(Alg::Sha512)
    } else {
        None
    }
}

/// Where the first `:` is, if any.
fn first_colon(text: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < text.len() && text[i] != b':' {
        i += 1;
    }
    if i < text.len() {
        Some(i)
    } else {
        None
    }
}

/// The value of a lower case hex digit.
fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// A hex digit of either case.
#[allow(clippy::manual_is_ascii_check)] // (`is_ascii_hexdigit` is a library call the proofs would model)
fn is_hex_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F')
}

/// The lower case hex digit of a value under 16.
fn digit(v: u8) -> u8 {
    if v < 10 {
        b'0' + v
    } else {
        b'a' + (v - 10)
    }
}

/// The digits of `text` from `digits` to its end, of an `alg` digest: the
/// bytes they stand for are put at the start of `out`.  `digits` is at most
/// the length of `text`.
fn read_digits(text: &[u8], digits: usize, alg: Alg, out: &mut [u8; MAX_RAW]) -> Result<(), Error> {
    let n = alg_len(alg);
    let got = text.len() - digits;
    if got != 2 * n {
        return Err(Error::Length {
            alg,
            digits,
            got,
            want: 2 * n,
        });
    }
    let mut i = 0;
    let mut ok = true;
    while i < n && ok {
        match (
            nibble(text[digits + 2 * i]),
            nibble(text[digits + 2 * i + 1]),
        ) {
            (Some(hi), Some(lo)) => out[i] = hi << 4 | lo,
            _ => ok = false,
        }
        i += 1;
    }
    if ok {
        Ok(())
    } else {
        Err(Error::NotHex { digits })
    }
}

/// The digits of an `alg` digest alone, with no algorithm and no `:`: the
/// bytes they stand for go to the start of `out`.
pub fn from_hex(alg: Alg, hex: &[u8], out: &mut [u8; MAX_RAW]) -> Result<(), Error> {
    read_digits(hex, 0, alg, out)
}

/// The error of a name, up to the `:` at `colon`, that no algorithm has.
fn unknown_name(kind: Kind, colon: usize) -> Error {
    match kind {
        Kind::Content => Error::UnknownAlgorithm(colon),
        Kind::FsVerity => Error::UnknownKind(colon),
    }
}

/// Parse `<prefix><alg><suffix>:<hex>`, a digest of this `kind`.
fn parse_named(
    text: &[u8],
    prefix: &[u8],
    suffix: &[u8],
    kind: Kind,
    out: &mut [u8; MAX_RAW],
) -> Result<Parsed, Error> {
    let Some(colon) = first_colon(text) else {
        return Err(Error::NoAlgorithm);
    };
    let Some(alg) = alg_between(text, colon, prefix, suffix) else {
        return Err(unknown_name(kind, colon));
    };
    match read_digits(text, colon + 1, alg, out) {
        Ok(()) => Ok(Parsed { kind, alg }),
        Err(e) => Err(e),
    }
}

/// Parse an OCI digest `<alg>:<hex>`: the bytes go to the start of `out`.
pub fn parse(text: &[u8], out: &mut [u8; MAX_RAW]) -> Result<Parsed, Error> {
    parse_named(text, NOTHING, NOTHING, Kind::Content, out)
}

/// Parse the explicit text of an fs-verity digest,
/// `fsverity-<alg>-12:<hex>`.
pub fn parse_fsverity(text: &[u8], out: &mut [u8; MAX_RAW]) -> Result<Parsed, Error> {
    parse_named(text, FSVERITY, BLOCK_12, Kind::FsVerity, out)
}

/// Parse the form of an fs-verity digest in the TOC of a layer,
/// `<alg>-12:<hex>`.
pub fn parse_toc_fsverity(text: &[u8], out: &mut [u8; MAX_RAW]) -> Result<Parsed, Error> {
    parse_named(text, NOTHING, BLOCK_12, Kind::FsVerity, out)
}

/// Parse the key of a file of a pull: the fs-verity text when it begins
/// with `fsverity-`, else an OCI digest.
pub fn parse_key(text: &[u8], out: &mut [u8; MAX_RAW]) -> Result<Parsed, Error> {
    if has_at(text, 0, FSVERITY) {
        parse_fsverity(text, out)
    } else {
        parse(text, out)
    }
}

/// Parse the hex of an image id, whose length tells the algorithm: 64
/// digits are a sha256, 128 a sha512.
pub fn from_id(id: &[u8], out: &mut [u8; MAX_RAW]) -> Result<Alg, Error> {
    let alg = if id.len() == 2 * alg_len(Alg::Sha256) {
        Alg::Sha256
    } else if id.len() == 2 * alg_len(Alg::Sha512) {
        Alg::Sha512
    } else {
        return Err(Error::IdLength(id.len()));
    };
    match from_hex(alg, id, out) {
        Ok(()) => Ok(alg),
        Err(e) => Err(e),
    }
}

/// Whether `s` is an id or a prefix of one: hexadecimal digits only (any
/// case), at least one.
pub fn is_hex_id(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() && is_hex_byte(s[i]) {
        i += 1;
    }
    i > 0 && i == s.len()
}

/// Write the lower case hex digits of the bytes of an `alg` digest, `raw`,
/// to the start of `out`; the number of digits.
pub fn encode(alg: Alg, raw: &[u8; MAX_RAW], out: &mut [u8; 2 * MAX_RAW]) -> usize {
    let n = alg_len(alg);
    let mut i = 0;
    while i < n {
        out[2 * i] = digit(raw[i] >> 4);
        out[2 * i + 1] = digit(raw[i] & 15);
        i += 1;
    }
    2 * n
}

#[cfg(test)]
mod tests;
