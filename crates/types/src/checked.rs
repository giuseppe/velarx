// SPDX-License-Identifier: Apache-2.0
//! Bytes that were hashed, so that a function that needs a manifest or a
//! configuration that is the one its digest names says so in its type: a
//! [`Checked`] is made only by hashing its bytes, a [`Parsed`] only from a
//! `Checked`, and an [`Image`] only of a manifest and the configuration that
//! manifest names.

use crate::digest::{Algorithm, Digest};
use crate::{ImageError, ImageResult, OciConfig, OciDescriptor, OciManifest};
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

    pub fn checked(&self) -> &Checked {
        &self.checked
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

/// The media type of the configuration of an image made here.
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";

/// The manifest of an image and the configuration it names.
#[derive(Debug, Clone)]
pub struct Image {
    manifest: Parsed<OciManifest>,
    config: Parsed<OciConfig>,
}

impl Image {
    pub fn new(manifest: Parsed<OciManifest>, config: Parsed<OciConfig>) -> ImageResult<Self> {
        if config.digest() != manifest.config.digest {
            return Err(ImageError::DigestMismatch {
                expected: manifest.config.digest.to_string(),
                actual: config.digest().to_string(),
            });
        }
        Ok(Self { manifest, config })
    }

    /// The image made here of the configuration `config`, with the manifest
    /// that `manifest` gives for the descriptor of it, under digests of `alg`.
    pub fn made(
        alg: Algorithm,
        config: &serde_json::Value,
        manifest: impl FnOnce(OciDescriptor) -> OciManifest,
    ) -> ImageResult<Self> {
        let config: Parsed<OciConfig> =
            Parsed::read(Checked::hashed(alg, serde_json::to_vec(config)?))?;
        let manifest = manifest(OciDescriptor {
            media_type: OCI_CONFIG.into(),
            digest: config.digest(),
            size: config.bytes().len() as i64,
            annotations: Default::default(),
        });
        let bytes = serde_json::to_vec(&manifest)?;
        Self::new(Parsed::read(Checked::hashed(alg, bytes))?, config)
    }

    /// The image with `manifest` instead of its own, under a digest of the
    /// same algorithm.
    pub fn restated(self, manifest: &OciManifest) -> ImageResult<Self> {
        let bytes = serde_json::to_vec(manifest)?;
        let alg = self.manifest.digest().alg();
        Self::new(Parsed::read(Checked::hashed(alg, bytes))?, self.config)
    }

    pub fn manifest(&self) -> &Parsed<OciManifest> {
        &self.manifest
    }

    pub fn config(&self) -> &Parsed<OciConfig> {
        &self.config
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

    #[test]
    fn an_image_has_the_configuration_its_manifest_names() {
        let image = |alg, os: &str| {
            let config = serde_json::json!({"architecture": "amd64", "os": os});
            Image::made(alg, &config, |config| OciManifest {
                schema_version: 2,
                media_type: None,
                config,
                layers: Vec::new(),
                annotations: Default::default(),
            })
            .unwrap()
        };
        for alg in Algorithm::ALL {
            let (one, other) = (image(alg, "linux"), image(alg, "linuz"));
            assert_eq!(one.manifest().digest().alg(), alg);
            Image::new(one.manifest().clone(), one.config().clone()).unwrap();
            let e = Image::new(one.manifest().clone(), other.config().clone()).unwrap_err();
            assert!(matches!(e, ImageError::DigestMismatch { .. }), "{e}");
            // another manifest names the configuration still
            let mut manifest = OciManifest::clone(one.manifest());
            manifest.annotations.insert("a".into(), "b".into());
            let restated = one.clone().restated(&manifest).unwrap();
            assert_ne!(restated.manifest().digest(), one.manifest().digest());
            assert_eq!(restated.manifest().annotations, manifest.annotations);
            // ... or is refused
            manifest.config.digest = other.config().digest();
            assert!(one.restated(&manifest).is_err());
        }
    }
}
