// SPDX-License-Identifier: Apache-2.0
//! Bytes a peer sent that were checked against the digest they were asked
//! by.  [`Checked`] has private fields and one constructor, [`Checked::of`],
//! which hashes: a function that takes a `&Checked` (the chunk path of a
//! [`Sink`](crate::provider::Sink)) is given bytes whose digest is the one
//! named, and the compiler, not a flag next to the data, says so.

/// A chunk whose bytes have the digest it is named by (in its kind and its
/// algorithm, `limits::names`).
#[derive(Debug)]
pub struct Checked {
    digest: String,
    data: Vec<u8>,
}

/// A chunk whose bytes are not what its digest names: only the digest is
/// kept (to say which), the bytes are dropped.
#[derive(Debug)]
pub struct Refused {
    pub digest: String,
}

impl Checked {
    /// Hash `data` and keep it if it is what `digest` names.
    pub fn of(digest: String, data: Vec<u8>) -> Result<Self, Refused> {
        if crate::limits::names(&digest, &data) {
            Ok(Self { digest, data })
        } else {
            Err(Refused { digest })
        }
    }

    /// The digest the bytes were asked by (and have).
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256(data: &[u8]) -> String {
        velarx_types::digest::Digest::of(velarx_types::digest::Algorithm::Sha256, data).to_string()
    }

    #[test]
    fn only_the_bytes_of_the_digest_are_checked() {
        let good = Checked::of(sha256(b"abc"), b"abc".to_vec()).unwrap();
        assert_eq!(good.data(), b"abc");
        assert_eq!(good.digest(), sha256(b"abc"));
        let bad = Checked::of(sha256(b"abc"), b"abd".to_vec()).unwrap_err();
        assert_eq!(bad.digest, sha256(b"abc"));
        assert!(Checked::of("not a digest".into(), b"abc".to_vec()).is_err());
    }
}
