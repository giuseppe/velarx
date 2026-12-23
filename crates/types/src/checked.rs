// SPDX-License-Identifier: Apache-2.0
//! Bytes that were hashed, so that a function that needs a manifest or a
//! configuration that is the one its digest names says so in its type: a
//! [`Checked`] is made only by hashing its bytes, and a [`Parsed`] only from
//! a `Checked`.

use crate::digest::{Algorithm, Digest};
use crate::{ImageError, ImageResult};
use bytes::Bytes;

/// Bytes and the digest they have.
#[derive(Debug, Clone)]
pub struct Checked {
    digest: Digest,
    bytes: Bytes,
}

impl Checked {
    /// The `bytes` that `named` names: an error unless they have that digest.
    pub fn of(named: &Digest, bytes: impl Into<Bytes>) -> ImageResult<Self> {
        let checked = Self::hashed(named.alg(), bytes);
        if checked.digest != *named {
            return Err(ImageError::DigestMismatch {
                expected: named.to_string(),
                actual: checked.digest.to_string(),
            });
        }
        Ok(checked)
    }

    /// `bytes` that no digest names yet (what a tag gave, what is made here),
    /// under the digest they have with `alg`.
    pub fn hashed(alg: Algorithm, bytes: impl Into<Bytes>) -> Self {
        let bytes = bytes.into();
        Self {
            digest: Digest::of(alg, &bytes),
            bytes,
        }
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }

    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }
}

/// A JSON document read from bytes that were hashed.
#[derive(Debug, Clone)]
pub struct Parsed<T> {
    value: T,
    checked: Checked,
}

impl<T: serde::de::DeserializeOwned> Parsed<T> {
    pub fn read(checked: Checked) -> serde_json::Result<Self> {
        Ok(Self {
            value: serde_json::from_slice(&checked.bytes)?,
            checked,
        })
    }
}

impl<T> Parsed<T> {
    pub fn digest(&self) -> Digest {
        self.checked.digest
    }

    pub fn bytes(&self) -> &Bytes {
        &self.checked.bytes
    }

    /// The document and the bytes it was read from.
    pub fn into_parts(self) -> (T, Checked) {
        (self.value, self.checked)
    }
}

impl<T> std::ops::Deref for Parsed<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_taken_only_under_the_digest_they_have() {
        for alg in Algorithm::ALL {
            let named = Digest::of(alg, b"[1]");
            let checked = Checked::of(&named, &b"[1]"[..]).unwrap();
            assert_eq!(checked.digest(), Checked::hashed(alg, &b"[1]"[..]).digest());
            assert_eq!(*Parsed::<Vec<u8>>::read(checked).unwrap(), [1]);
            let e = Checked::of(&named, &b"[2]"[..]).unwrap_err();
            assert!(matches!(e, ImageError::DigestMismatch { .. }), "{e}");
            // (the same bits as the name of an object are another digest)
            assert!(Checked::of(&named.as_fsverity(), &b"[1]"[..]).is_err());
        }
    }
}
