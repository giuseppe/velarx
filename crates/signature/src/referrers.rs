// SPDX-License-Identifier: Apache-2.0
//! Sigstore signatures as OCI referrers: the artifact manifests whose
//! `subject` is the signed manifest, which a registry lists at
//! `/v2/NAME/referrers/DIGEST` (or, one that has no such endpoint, in the
//! index tagged with the digest, the referrers tag schema).  cosign writes
//! them with `--registry-referrers-mode oci-1-1`.
//!
//! No I/O: what is read here comes from a registry and is untrusted, so
//! every list is bounded and a digest is a string checked by its caller
//! before a request is made for it.

use crate::sigstore::{Error, Sigstore, SIGSTORE_MEDIA_TYPE};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The `artifactType` of the manifest of a cosign signature.
pub const SIGNATURE_ARTIFACT_TYPE: &str = "application/vnd.dev.cosign.artifact.sig.v1+json";

/// The media type of the manifest of a referrer.
pub const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// The media type of an index, which lists the referrers.
pub const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

/// The media type of the empty configuration of an artifact.
pub const EMPTY_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";

/// The empty configuration of an artifact: `{}`.
pub const EMPTY_CONFIG: &[u8] = b"{}";

/// The digest of [`EMPTY_CONFIG`].
pub const EMPTY_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

/// Most descriptors of a listing looked at.
pub const MAX_SCANNED: usize = 1024;

/// Most signature manifests read.
pub const MAX_MANIFESTS: usize = 64;

/// Most signature layers taken from all the referrers of an image.
pub const MAX_LAYERS: usize = 512;

/// A descriptor of a listing of referrers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Referrer {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
}

/// A listing of referrers: an OCI index.  A descriptor that is not one (no
/// media type, no digest...) is left out; the others are kept.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Index {
    #[serde(deserialize_with = "descriptors")]
    pub manifests: Vec<Referrer>,
}

fn descriptors<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<Referrer>, D::Error> {
    let all = Vec::<serde_json::Value>::deserialize(de)?;
    Ok(all
        .into_iter()
        .filter_map(|d| serde_json::from_value(d).ok())
        .collect())
}

/// A layer of an artifact manifest.  Two layers are the same signature
/// when they are equal: media type, digest, size and annotations (which
/// hold the signature itself).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Layer {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// What the registry fetcher answers to a request for the referrers of a
/// manifest: the signature layers the referrers have (not their payloads), at
/// most [`MAX_LAYERS`].  It comes from another process: [`Known::bounded`] is
/// what is used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    pub signatures: Vec<Layer>,
}

impl Known {
    /// The document with no more than [`MAX_LAYERS`] layers.
    pub fn bounded(mut self) -> Self {
        self.signatures.truncate(MAX_LAYERS);
        self
    }

    /// Whether the registry lists `layer` already: a signature with the same
    /// media type, payload, size and annotations.
    pub fn lists(&self, layer: &Layer) -> bool {
        self.signatures.contains(layer)
    }
}

/// The descriptor of the signed manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subject {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

/// The configuration descriptor of an artifact manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Config {
    media_type: String,
    digest: String,
    size: u64,
}

/// The manifest of a referrer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Artifact {
    schema_version: u32,
    media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    config: Config,
    pub layers: Vec<Layer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
}

/// The tag under which a registry without the referrers endpoint keeps the
/// index of the referrers of `digest` (`ALGORITHM-HEX`): the algorithm cut
/// to 32 characters and the hex to 64, as the distribution spec says, so
/// the tag of a sha512 is a tag.  None when `digest` is not `algorithm:hex`.
pub fn tag_schema_tag(digest: &str) -> Option<String> {
    let (algorithm, hex) = digest.split_once(':')?;
    let algorithm_ok = !algorithm.is_empty()
        && algorithm
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+._-".contains(&b));
    let hex_ok = !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    (algorithm_ok && hex_ok).then(|| {
        format!(
            "{}-{}",
            &algorithm[..algorithm.len().min(32)],
            &hex[..hex.len().min(64)]
        )
    })
}

/// The descriptors of `index` that may hold a cosign signature: a manifest
/// of the signature artifact type (a registry may ignore the filter it was
/// asked), of the first [`MAX_SCANNED`] descriptors, at most
/// [`MAX_MANIFESTS`] of them.
pub fn candidates(index: &Index) -> impl Iterator<Item = &Referrer> {
    index
        .manifests
        .iter()
        .take(MAX_SCANNED)
        .filter(|r| is_candidate(r))
        .take(MAX_MANIFESTS)
}

/// Whether the descriptor is one of a manifest that may hold a cosign
/// signature.
pub fn is_candidate(r: &Referrer) -> bool {
    r.media_type == MANIFEST_MEDIA_TYPE
        && r.artifact_type.as_deref() == Some(SIGNATURE_ARTIFACT_TYPE)
}

/// The layers of `artifact` that are signatures, at most `room` of them.
pub fn signature_layers(artifact: &Artifact, room: usize) -> impl Iterator<Item = &Layer> {
    artifact
        .layers
        .iter()
        .filter(|l| l.media_type == SIGSTORE_MEDIA_TYPE)
        .take(room)
}

fn sha256_digest(data: &[u8]) -> Result<String, Error> {
    let hash = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)
        .map_err(|e| Error(e.to_string()))?;
    Ok(format!("sha256:{}", hex::encode(hash)))
}

/// The layer that holds `signature`.
pub fn layer_of(signature: &Sigstore) -> Result<Layer, Error> {
    Ok(Layer {
        media_type: signature.mime_type.clone(),
        digest: sha256_digest(&signature.payload)?,
        size: signature.payload.len() as u64,
        annotations: signature.annotations.clone(),
    })
}

/// The manifest that attaches `layer` to `subject`, and its digest.
pub fn artifact_for(subject: &Subject, layer: &Layer) -> Result<(Vec<u8>, String), Error> {
    let artifact = Artifact {
        schema_version: 2,
        media_type: MANIFEST_MEDIA_TYPE.into(),
        artifact_type: Some(SIGNATURE_ARTIFACT_TYPE.into()),
        config: Config {
            media_type: EMPTY_MEDIA_TYPE.into(),
            digest: EMPTY_DIGEST.into(),
            size: EMPTY_CONFIG.len() as u64,
        },
        layers: vec![layer.clone()],
        subject: Some(subject.clone()),
    };
    let bytes = serde_json::to_vec(&artifact).map_err(|e| Error(e.to_string()))?;
    let digest = sha256_digest(&bytes)?;
    Ok((bytes, digest))
}

/// The index of the referrers tag schema with the manifest `digest` of
/// `size` bytes added (`existing`, the bytes of the index, or none), the
/// other entries as they are.  An index that already lists `digest` is
/// returned as it is.  Something that is not an OCI index is an error:
/// what is not understood is not overwritten.
pub fn merged(existing: Option<&[u8]>, digest: &str, size: u64) -> Result<Vec<u8>, Error> {
    let mut index = match existing {
        Some(bytes) => serde_json::from_slice::<serde_json::Value>(bytes)
            .ok()
            .filter(|v| {
                v["mediaType"]
                    .as_str()
                    .is_none_or(|m| m == INDEX_MEDIA_TYPE)
                    && v["manifests"].is_array()
            })
            .ok_or_else(|| Error("the referrers index is not an OCI index".into()))?,
        None => serde_json::json!({
            "schemaVersion": 2,
            "mediaType": INDEX_MEDIA_TYPE,
            "manifests": [],
        }),
    };
    let manifests = index["manifests"].as_array_mut().expect("checked above");
    if !manifests.iter().any(|m| m["digest"] == digest) {
        manifests.push(serde_json::json!({
            "mediaType": MANIFEST_MEDIA_TYPE,
            "digest": digest,
            "size": size,
            "artifactType": SIGNATURE_ARTIFACT_TYPE,
        }));
    }
    serde_json::to_vec(&index).map_err(|e| Error(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA256: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn referrer(media_type: &str, artifact_type: Option<&str>) -> Referrer {
        Referrer {
            media_type: media_type.into(),
            digest: SHA256.into(),
            size: 1,
            artifact_type: artifact_type.map(str::to_string),
        }
    }

    fn sigstore(payload: &[u8], annotation: &str) -> Sigstore {
        Sigstore {
            mime_type: SIGSTORE_MEDIA_TYPE.into(),
            payload: payload.to_vec(),
            annotations: BTreeMap::from([("sig".to_string(), annotation.to_string())]),
        }
    }

    #[test]
    fn the_empty_config_is_what_its_digest_says() {
        assert_eq!(sha256_digest(EMPTY_CONFIG).unwrap(), EMPTY_DIGEST);
    }

    #[test]
    fn the_tag_of_the_tag_schema_is_the_digest_with_a_dash() {
        assert_eq!(
            tag_schema_tag(SHA256).as_deref(),
            Some("sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
    }

    /// A sha512 digest has 128 digits: the tag keeps 64, as the spec says,
    /// so it fits the 128 characters of a tag.
    #[test]
    fn the_tag_of_a_sha512_is_cut_to_the_length_of_a_tag() {
        let hex = "ab".repeat(64);
        let tag = tag_schema_tag(&format!("sha512:{hex}")).unwrap();
        assert_eq!(tag, format!("sha512-{}", &hex[..64]));
        assert!(tag.len() <= 128);
        let long = format!("{}:{hex}", "a".repeat(40));
        assert_eq!(
            tag_schema_tag(&long).unwrap(),
            format!("{}-{}", "a".repeat(32), &hex[..64])
        );
    }

    #[test]
    fn what_is_not_a_digest_has_no_tag() {
        for bad in [
            "",
            "sha256",
            "sha256:",
            ":ab",
            "sha256:xyz",
            "SHA256:ab",
            "a/b:cd",
        ] {
            assert_eq!(tag_schema_tag(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_signature_manifests_are_candidates() {
        let index = Index {
            manifests: vec![
                referrer(MANIFEST_MEDIA_TYPE, Some(SIGNATURE_ARTIFACT_TYPE)),
                referrer(MANIFEST_MEDIA_TYPE, Some("application/spdx+json")),
                referrer(MANIFEST_MEDIA_TYPE, None),
                referrer(INDEX_MEDIA_TYPE, Some(SIGNATURE_ARTIFACT_TYPE)),
            ],
        };
        assert_eq!(candidates(&index).count(), 1);
    }

    /// A descriptor that lacks a field does not drop the others of the
    /// listing.
    #[test]
    fn a_bad_descriptor_does_not_drop_the_listing() {
        let index: Index = serde_json::from_str(&format!(
            r#"{{"manifests":[
                {{"digest":"{SHA256}","size":1}},
                "junk",
                {{"mediaType":"{MANIFEST_MEDIA_TYPE}","digest":"{SHA256}","size":1,"artifactType":"{SIGNATURE_ARTIFACT_TYPE}"}},
                {{"mediaType":"{MANIFEST_MEDIA_TYPE}","size":1}}
            ]}}"#
        ))
        .unwrap();
        assert_eq!(index.manifests.len(), 1);
        assert_eq!(candidates(&index).count(), 1);
        assert!(serde_json::from_str::<Index>(r#"{"manifests":3}"#).is_err());
    }

    #[test]
    fn the_candidates_are_bounded() {
        let one = referrer(MANIFEST_MEDIA_TYPE, Some(SIGNATURE_ARTIFACT_TYPE));
        let index = Index {
            manifests: vec![one.clone(); MAX_SCANNED * 2],
        };
        assert_eq!(candidates(&index).count(), MAX_MANIFESTS);
        // (a signature manifest after the descriptors looked at is not read)
        let mut manifests = vec![referrer(MANIFEST_MEDIA_TYPE, None); MAX_SCANNED];
        manifests.push(one);
        assert_eq!(candidates(&Index { manifests }).count(), 0);
    }

    #[test]
    fn only_signature_layers_are_taken_and_at_most_room() {
        let (bytes, _) = artifact_for(
            &Subject {
                media_type: MANIFEST_MEDIA_TYPE.into(),
                digest: SHA256.into(),
                size: 5,
            },
            &layer_of(&sigstore(b"p", "s")).unwrap(),
        )
        .unwrap();
        let mut artifact: Artifact = serde_json::from_slice(&bytes).unwrap();
        let signature = artifact.layers[0].clone();
        artifact.layers.push(Layer {
            media_type: "application/vnd.dsse.envelope.v1+json".into(),
            ..signature.clone()
        });
        artifact.layers.extend(vec![signature; 5]);
        assert_eq!(signature_layers(&artifact, 100).count(), 6);
        assert_eq!(signature_layers(&artifact, 2).count(), 2);
        assert_eq!(signature_layers(&artifact, 0).count(), 0);
    }

    /// The manifest written is the one of the OCI artifact guidance: the
    /// empty config, the layer, the subject and the artifact type.
    #[test]
    fn the_manifest_of_a_signature_is_an_artifact_of_its_subject() {
        let subject = Subject {
            media_type: MANIFEST_MEDIA_TYPE.into(),
            digest: SHA256.into(),
            size: 7,
        };
        let layer = layer_of(&sigstore(b"{}x", "abc")).unwrap();
        let (bytes, digest) = artifact_for(&subject, &layer).unwrap();
        let expected = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST_MEDIA_TYPE,
            "artifactType": SIGNATURE_ARTIFACT_TYPE,
            "config": {"mediaType": EMPTY_MEDIA_TYPE, "digest": EMPTY_DIGEST, "size": 2},
            "layers": [{
                "mediaType": SIGSTORE_MEDIA_TYPE,
                "digest": sha256_digest(b"{}x").unwrap(),
                "size": 3,
                "annotations": {"sig": "abc"},
            }],
            "subject": {"mediaType": MANIFEST_MEDIA_TYPE, "digest": SHA256, "size": 7},
        });
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            expected
        );
        assert_eq!(digest, sha256_digest(&bytes).unwrap());
        assert_eq!(artifact_for(&subject, &layer).unwrap(), (bytes, digest));
    }

    #[test]
    fn a_layer_is_the_same_signature_only_when_every_field_is() {
        let a = layer_of(&sigstore(b"payload", "one")).unwrap();
        assert_eq!(a, layer_of(&sigstore(b"payload", "one")).unwrap());
        assert_ne!(a, layer_of(&sigstore(b"payload", "two")).unwrap());
        assert_ne!(a, layer_of(&sigstore(b"payloae", "one")).unwrap());
        assert_ne!(
            a,
            Layer {
                media_type: "x".into(),
                ..a.clone()
            }
        );
        assert_ne!(
            a,
            Layer {
                size: 8,
                ..a.clone()
            }
        );
    }

    /// A signature is listed already only when every field of its layer is
    /// the one of a layer of the document.
    #[test]
    fn a_signature_is_listed_when_an_equal_layer_is() {
        let listed = layer_of(&sigstore(b"payload", "one")).unwrap();
        let known = Known {
            signatures: vec![layer_of(&sigstore(b"other", "x")).unwrap(), listed],
        };
        assert!(known.lists(&layer_of(&sigstore(b"payload", "one")).unwrap()));
        assert!(!known.lists(&layer_of(&sigstore(b"payload", "two")).unwrap()));
        assert!(!known.lists(&layer_of(&sigstore(b"payloae", "one")).unwrap()));
        assert!(!Known::default().lists(&layer_of(&sigstore(b"payload", "one")).unwrap()));
    }

    #[test]
    fn the_index_of_the_tag_schema_gets_the_referrer_once_and_keeps_the_others() {
        let first = merged(None, SHA256, 9).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(v["mediaType"], INDEX_MEDIA_TYPE);
        assert_eq!(v["manifests"].as_array().unwrap().len(), 1);
        assert_eq!(v["manifests"][0]["artifactType"], SIGNATURE_ARTIFACT_TYPE);
        assert_eq!(merged(Some(&first), SHA256, 9).unwrap(), first);

        let foreign = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"x","digest":"sha256:ff","size":1,"artifactType":"sbom","annotations":{"a":"b"}}]}"#;
        let both = merged(Some(foreign), SHA256, 9).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&both).unwrap();
        assert_eq!(v["manifests"].as_array().unwrap().len(), 2);
        assert_eq!(v["manifests"][0]["annotations"]["a"], "b");
    }

    #[test]
    fn what_is_not_an_index_is_not_overwritten() {
        for bad in [
            &br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}"#[..],
            b"not json",
            br#"{"mediaType":"application/vnd.oci.image.index.v1+json"}"#,
            b"[]",
        ] {
            assert!(merged(Some(bad), SHA256, 1).is_err());
        }
    }
}
