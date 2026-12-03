// SPDX-License-Identifier: Apache-2.0
//! The signatures of a push: made with the private key of the user, kept
//! where registries.d says for the destination, as containers/image does
//! (`copy --sign-by-sigstore-private-key`): the layers of the manifest
//! tagged `ALGO-HEX.sig` of the repository (sigstore attachments), an OCI
//! artifact manifest whose subject is the signed manifest (a referrer), or
//! both, as `sigstore-attachments-write` of registries.d says, or the staging
//! directory of the signature storage.

use super::*;
use velarx_signature::referrers;
use velarx_signature::registries_d::{self, WriteMode};
use velarx_signature::sign::Signer;
use velarx_signature::sigstore::{Sigstore, SIGSTORE_MEDIA_TYPE};

/// Where the signatures of a push go.
#[derive(Debug, Clone)]
pub(in crate::services::image) enum Sink {
    /// Sigstore attachments in the repository of the destination, written
    /// as the mode says.
    Attachments(WriteMode),
    /// Files of the signature storage: the base URL of the repository.
    Staging(String),
}

/// The signature of a push: the key and how it names the image.
#[derive(Clone)]
pub(in crate::services::image) struct Signing {
    pub(in crate::services::image) signer: Arc<Signer>,
    pub(in crate::services::image) sink: Sink,
    /// The name the signatures give the image: what a policy compares the
    /// name a pull was asked by with.
    pub(in crate::services::image) identity: String,
}

/// The manifest a signature is made for: its digest, and its descriptor
/// (media type and size), which a referrer's subject has: those of the
/// bytes that were pushed, not those a list says of them.
#[derive(Debug, Clone)]
pub(in crate::services::image) struct Signed {
    digest: Digest,
    subject: referrers::Subject,
}

impl Signed {
    /// The manifest of the digest `digest`, which has `media_type` and is
    /// `size` bytes.
    pub(in crate::services::image) fn new(digest: Digest, media_type: &str, size: u64) -> Self {
        Self {
            subject: referrers::Subject {
                media_type: media_type.to_string(),
                digest: digest.to_string(),
                size,
            },
            digest,
        }
    }
}

/// The registry a push talks to: the connection, the worker and the access
/// that go together wherever a push makes a request.
#[derive(Clone, Copy)]
pub(super) struct Remote<'a> {
    pub(super) staged: &'a Arc<StagedPush>,
    pub(super) worker: &'a PushWorker,
    pub(super) destination: &'a ImageReference,
    pub(super) tls_verify: bool,
    pub(super) access: &'a velarx_registry::auth::RegistryAccess,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn creator() -> String {
    format!("velarx {}", env!("CARGO_PKG_VERSION"))
}

impl Sink {
    /// Refuse to sign a manifest named by a sha512 where the signature is
    /// written under a tag: the cosign tag is the text of the digest, and
    /// `sha512-` and 128 digits do not fit a tag.  A referrer has no such
    /// tag (the tag schema's is cut as the spec says).
    pub(in crate::services::image) fn check_signable(&self, alg: Algorithm) -> ImageResult<()> {
        if alg == Algorithm::Sha256 {
            return Ok(());
        }
        match self {
            Sink::Attachments(mode) if !mode.writes_cosign_tag() => Ok(()),
            Sink::Attachments(_) => Err(ImageError::Invalid(format!(
                "signing an image with a {alg} manifest digest needs `sigstore-attachments-write: referrers` in registries.d: the cosign tag of a {alg} digest is longer than a tag may be"
            ))),
            Sink::Staging(_) => Err(ImageError::Invalid(format!(
                "signing an image with a {alg} manifest digest is not supported with a signature storage: set use-sigstore-attachments and `sigstore-attachments-write: referrers` in registries.d"
            ))),
        }
    }
}

impl ImageService {
    /// What signs a push to `destination`, decided before anything is
    /// uploaded: the key, and where registries.d has the signatures go.
    pub(in crate::services::image) fn signing_for(
        &self,
        signer: &Arc<Signer>,
        destination: &ImageReference,
        identity: Option<&str>,
    ) -> ImageResult<Signing> {
        let reference = super::super::signatures::intended(destination)?;
        let config = self.registries_config()?;
        let sink = if config.use_sigstore_attachments(&reference) {
            Sink::Attachments(config.sigstore_attachments_write(&reference))
        } else if config.lookaside(&reference, true).is_some() {
            let base = config
                .lookaside_base(&reference, true)
                .map_err(ImageError::Registry)?;
            if registries_d::file_path(&base).is_none() {
                return Err(ImageError::Registry(format!(
                    "pushing signatures to {base} is not supported: a signature storage to write to is a file: URL"
                )));
            }
            Sink::Staging(base)
        } else {
            return Err(ImageError::Registry(
                "Pushing signatures to a Docker Registry is not supported, and there is no applicable \
                 signature storage configured: set use-sigstore-attachments in registries.d"
                    .into(),
            ));
        };
        let identity = match identity {
            Some(i) => i.to_string(),
            None => {
                let mut named = destination.clone();
                named.digest = None;
                if named.tag.is_none() {
                    named.tag = Some("latest".into());
                }
                super::super::signatures::intended(&named)?.string()
            }
        };
        Ok(Signing {
            signer: signer.clone(),
            sink,
            identity,
        })
    }

    /// Sign the manifest `signed`, pushed just now or in the repository already to the destination of `remote`.
    pub(super) async fn sign_pushed(
        &self,
        signing: &Signing,
        remote: &Remote<'_>,
        signed: Signed,
    ) -> ImageResult<()> {
        let digest = signed.digest;
        signing.sink.check_signable(digest.alg())?;
        let text = digest.to_string();
        let signature = signing
            .signer
            .sign_manifest(&text, &signing.identity, &creator(), now())
            .map_err(|e| ImageError::Registry(format!("signing {digest}: {e}")))?;
        match &signing.sink {
            Sink::Staging(base) => write_staged(base, &text, &signature),
            Sink::Attachments(mode) => {
                if mode.writes_cosign_tag() {
                    self.attach(remote, digest, signature.clone()).await?;
                }
                if mode.writes_referrers() {
                    self.refer(remote, &signed.subject, signature)
                        .await
                        .map_err(|e| {
                            ImageError::Registry(format!(
                                "writing the signature of {digest} as a referrer (sigstore-attachments-write: {}): {e}",
                                if mode.writes_cosign_tag() { "both" } else { "referrers" }
                            ))
                        })?;
                }
                Ok(())
            }
        }
    }

    /// Sign the manifest `signed` that is in the repository of
    /// `destination` already.
    pub(in crate::services::image) async fn sign_digest(
        &self,
        signing: &Signing,
        destination: &ImageReference,
        signed: Signed,
        tls_verify: bool,
        access: &velarx_registry::auth::RegistryAccess,
    ) -> ImageResult<()> {
        let client = self
            .resolver
            .with_tls_verify(tls_verify)
            .with_access(access);
        // (refuses a blocked registry or a name that is not valid)
        client.push_target(destination)?;
        let staged = self
            .staged_push(destination, tls_verify, access, None)
            .await?;
        let worker = self.push_worker(None);
        let remote = Remote {
            staged: &staged,
            worker: &worker,
            destination,
            tls_verify,
            access,
        };
        self.sign_pushed(signing, &remote, signed).await?;
        staged.finish().await
    }

    /// Add `signature` to the sigstore attachment manifest of `digest`.
    async fn attach(
        &self,
        remote: &Remote<'_>,
        digest: Digest,
        signature: Sigstore,
    ) -> ImageResult<()> {
        let Remote {
            staged,
            worker,
            destination,
            tls_verify,
            access,
        } = *remote;
        let tag = format!("{}-{}.sig", digest.alg(), digest.hex());
        destination.validate()?;
        let reader = self.inspect_destination(destination, tls_verify, access)?;
        let mut layers = match reader.manifest_opt(&tag).await? {
            Some((body, _)) => {
                serde_json::from_slice::<OciManifest>(&body)
                    .map_err(|e| {
                        ImageError::Registry(format!("invalid sigstore attachment manifest: {e}"))
                    })?
                    .layers
            }
            None => Vec::new(),
        };
        let payload = Bytes::from(signature.payload);
        let payload_digest = Digest::of(Algorithm::Sha256, &payload);
        let annotations: HashMap<String, String> = signature.annotations.into_iter().collect();
        let known = layers.iter().any(|l| {
            l.digest == payload_digest
                && l.media_type == SIGSTORE_MEDIA_TYPE
                && l.annotations == annotations
        });
        if !known {
            let object = worker.object(
                &payload_digest,
                payload.len() as u64,
                SIGSTORE_MEDIA_TYPE,
                Role::Blob,
                Vec::new(),
            );
            worker
                .ensure(
                    staged,
                    (&payload_digest, &object),
                    Source::Bytes(payload.clone()),
                    true,
                )
                .await?;
            layers.push(OciDescriptor {
                media_type: SIGSTORE_MEDIA_TYPE.to_string(),
                digest: payload_digest,
                size: payload.len() as i64,
                annotations,
            });
        }
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": "",
            "os": "",
            "rootfs": {
                "type": "layers",
                "diff_ids": layers.iter().map(|l| l.digest.to_string()).collect::<Vec<_>>(),
            },
        }))?;
        let config = Bytes::from(config);
        let config_digest = Digest::of(Algorithm::Sha256, &config);
        let config_object = worker.object(
            &config_digest,
            config.len() as u64,
            OCI_CONFIG,
            Role::Config,
            Vec::new(),
        );
        worker
            .ensure(
                staged,
                (&config_digest, &config_object),
                Source::Bytes(config.clone()),
                true,
            )
            .await?;
        let manifest = OciManifest {
            schema_version: 2,
            media_type: Some(OCI_MANIFEST.to_string()),
            config: OciDescriptor {
                media_type: OCI_CONFIG.to_string(),
                digest: config_digest,
                size: config.len() as i64,
                annotations: HashMap::new(),
            },
            layers,
            annotations: HashMap::new(),
        };
        super::put_manifest_as(
            staged,
            &tag,
            OCI_MANIFEST,
            &serde_json::to_vec(&manifest)?,
            Algorithm::Sha256,
        )
        .await?;
        Ok(())
    }
}

impl ImageService {
    /// Write `signature` as a referrer of `subject`: an artifact manifest,
    /// unless the registry lists the same signature as a referrer already;
    /// and the index of the referrers tag schema, unless the registry said it
    /// indexed the manifest under its subject (`OCI-Subject`, the one thing
    /// that decides: a registry without the endpoint does not say it).
    async fn refer(
        &self,
        remote: &Remote<'_>,
        subject: &referrers::Subject,
        signature: Sigstore,
    ) -> ImageResult<()> {
        let Remote {
            staged,
            worker,
            destination,
            tls_verify,
            access,
        } = *remote;
        let invalid = |e: velarx_signature::sigstore::Error| ImageError::Invalid(e.to_string());
        let layer = referrers::layer_of(&signature).map_err(invalid)?;
        let reader = self.inspect_destination(destination, tls_verify, access)?;
        let known = match reader
            .referrers(&format!("{}@{}", destination.name(), subject.digest))
            .await
        {
            Ok(Some(doc)) => serde_json::from_slice::<referrers::Known>(&doc)
                .map(referrers::Known::bounded)
                .unwrap_or_else(|e| {
                    tracing::debug!(
                        "The referrers of {} are not a document: {}",
                        subject.digest,
                        velarx_types::printable(&e.to_string())
                    );
                    Default::default()
                }),
            Ok(None) => Default::default(),
            Err(e) => {
                tracing::debug!(
                    "The referrers of {} were not listed: {}",
                    subject.digest,
                    velarx_types::printable(&e.to_string())
                );
                Default::default()
            }
        };
        if known.lists(&layer) {
            return Ok(());
        }
        let payload = Bytes::from(signature.payload);
        let payload_digest: Digest = layer.digest.parse().map_err(|_| {
            ImageError::Invalid(format!("the digest {} of a signature", layer.digest))
        })?;
        let empty: Digest = referrers::EMPTY_DIGEST
            .parse()
            .map_err(|_| ImageError::Invalid("the digest of the empty configuration".into()))?;
        for (digest, bytes, media_type, role) in [
            (&payload_digest, payload, SIGSTORE_MEDIA_TYPE, Role::Blob),
            (
                &empty,
                Bytes::from_static(referrers::EMPTY_CONFIG),
                referrers::EMPTY_MEDIA_TYPE,
                Role::Config,
            ),
        ] {
            let object = worker.object(digest, bytes.len() as u64, media_type, role, Vec::new());
            worker
                .ensure(staged, (digest, &object), Source::Bytes(bytes), true)
                .await?;
        }
        let (artifact, artifact_digest) =
            referrers::artifact_for(subject, &layer).map_err(invalid)?;
        let reply = super::put_manifest_reply(
            staged,
            &artifact_digest,
            referrers::MANIFEST_MEDIA_TYPE,
            &artifact,
            Algorithm::Sha256,
        )
        .await?;
        // (the registry says it indexed the manifest under its subject: nothing
        // else lists it, whether the listing could be read or not)
        if reply.subject.as_deref() == Some(subject.digest.as_str()) {
            return Ok(());
        }
        let tag = referrers::tag_schema_tag(&subject.digest)
            .ok_or_else(|| ImageError::Invalid(format!("{} is not a digest", subject.digest)))?;
        let existing = reader.manifest_opt(&tag).await?;
        let index = referrers::merged(
            existing.as_ref().map(|(body, _)| &body[..]),
            &artifact_digest,
            artifact.len() as u64,
        )
        .map_err(|e| ImageError::Registry(format!("the index tagged {tag}: {e}")))?;
        super::put_manifest_as(
            staged,
            &tag,
            referrers::INDEX_MEDIA_TYPE,
            &index,
            Algorithm::Sha256,
        )
        .await?;
        Ok(())
    }
}

/// Write `signature` as the first `signature-N` of `digest` that is not
/// in the storage `base` (a `file:` URL of the repository).
fn write_staged(base: &str, digest: &str, signature: &Sigstore) -> ImageResult<()> {
    let blob = velarx_signature::sigstore::Signature::Sigstore(signature.clone()).to_blob();
    registries_d::write_lookaside(base, digest, &blob).map_err(ImageError::Registry)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A manifest named by a sha512 is signed only where the signature is
    /// not a tag (a referrer), and refused by name elsewhere; a sha256 one
    /// signs in every mode.
    #[test]
    fn a_sha512_manifest_is_signed_only_as_a_referrer() {
        for mode in [WriteMode::CosignTag, WriteMode::Referrers, WriteMode::Both] {
            assert!(Sink::Attachments(mode)
                .check_signable(Algorithm::Sha256)
                .is_ok());
        }
        assert!(Sink::Staging("file:///x".into())
            .check_signable(Algorithm::Sha256)
            .is_ok());
        assert!(Sink::Attachments(WriteMode::Referrers)
            .check_signable(Algorithm::Sha512)
            .is_ok());
        for sink in [
            Sink::Attachments(WriteMode::CosignTag),
            Sink::Attachments(WriteMode::Both),
        ] {
            let e = sink
                .check_signable(Algorithm::Sha512)
                .unwrap_err()
                .to_string();
            assert!(
                e.starts_with("signing an image with a sha512 manifest digest needs `sigstore-attachments-write: referrers`"),
                "{e}"
            );
        }
        let e = Sink::Staging("file:///x".into())
            .check_signable(Algorithm::Sha512)
            .unwrap_err()
            .to_string();
        assert!(e.contains("not supported with a signature storage"), "{e}");
    }
}
