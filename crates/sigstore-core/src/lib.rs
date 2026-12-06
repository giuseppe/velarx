// SPDX-License-Identifier: Apache-2.0
//! The decisions of a sigstore signature that are made on bytes and
//! numbers, before and around the cryptography.  The signature comes from a
//! registry or a file nobody vouched for.  What stays in the shell
//! (`velarx-signature`, sigstore.rs): JSON, PEM, certificates, hashes and
//! signatures (OpenSSL), the texts of the errors.
//!
//! The rules, for every byte string:
//!
//! 1. Nothing panics or reads out of bounds, whatever the bytes.
//! 2. `base64::decode` accepts exactly the canonical base64 of the
//!    standard alphabet (RFC 4648, 4): padding to a multiple of four, the
//!    unused bits of the last symbol zero, no other byte; and gives the
//!    bytes `base64::encode` made it from.
//! 3. `blob::head` frames a lookaside signature blob: a first byte that
//!    begins an OpenPGP message is a whole message; a NUL begins a format
//!    name that ends at the first newline, and the bytes after it are the
//!    payload; anything else is refused.
//! 4. `digest::algorithm` accepts `ALGO:HEX` for sha256, sha384 and sha512
//!    only, with exactly the lower case hexadecimal digits of that size.
//! 5. `roots::check` accepts a trust root of a `sigstoreSigned`
//!    requirement only when it has exactly one source of keys, Rekor goes
//!    with Fulcio and not with a PKI, and what a source needs is there.

pub mod base64;
pub mod blob;
pub mod digest;
pub mod roots;

#[cfg(test)]
mod tests;
