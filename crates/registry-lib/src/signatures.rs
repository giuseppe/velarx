// SPDX-License-Identifier: Apache-2.0
//! The signatures of an image as the registry has them, for a `GetFile` of signatures:
//! where registries.d says (a lookaside storage on the network, the layers
//! of the sigstore attachment of the manifest).  A lookaside storage in a
//! directory (`file:`) is not reached from here: the engine reads it.
//! What comes back is untrusted: the engine judges the signatures.

use crate::net::pool::Pool;
use crate::registry::RegistryService;
use base64::Engine;
use std::sync::Arc;
use velarx_content::fetcher::fetch::{FetcherError, SignedRecord};
use velarx_registry::target::MAX_MANIFEST_SIZE;
use velarx_signature::reference::DockerRef;
use velarx_signature::referrers::{self, Artifact, Index, Known, Layer};
use velarx_signature::registries_d::{self, RegistriesD};
use velarx_signature::sigstore::{Signature, Sigstore};
use velarx_types::digest::Digest;
use velarx_types::{printable, OciManifest};

/// Most layers of a sigstore attachment read.
const MAX_ATTACHMENTS: usize = 128;

/// The longest tag a registry takes.
const MAX_TAG: usize = 128;

fn failed(e: impl std::fmt::Display) -> FetcherError {
    FetcherError::failed(e.to_string())
}

fn bad(reason: impl Into<String>) -> FetcherError {
    FetcherError::InvalidArgument {
        reason: reason.into(),
    }
}

/// The signatures found so far, as the base64 of their blobs, and what is
/// left of the bytes they may take: the lookaside storage and the cosign tag
/// share `budget` (an error when it is not enough), the referrers have a
/// `referrer_budget` of their own (what does not fit is left out), so that
/// many referrers cannot make a signature of the tag too large.
struct Found {
    blobs: Vec<String>,
    budget: u64,
    referrer_budget: u64,
    /// Where the signatures of the registry start: those of the lookaside
    /// storage before it are never taken for the same as another
    registry_from: usize,
}

impl Found {
    /// What may be found for an answer of `max` bytes: the base64 of the
    /// blobs is a third larger, and the JSON that frames them (a few bytes
    /// for each, the digest) comes after.  The two budgets add up to 47/64
    /// of `max`, which is 47/48 of it once in base64: the slack, a 48th of
    /// `max`, is more than the framing of hundreds of signatures.
    fn within(max: u64) -> Self {
        Self {
            blobs: Vec::new(),
            budget: max / 2,
            referrer_budget: max / 4 - max / 64,
            registry_from: 0,
        }
    }

    fn add(&mut self, blob: &[u8]) -> Result<(), FetcherError> {
        self.take(blob, false)
    }

    /// `blob` is a signature of a referrer, whose own budget it takes, or
    /// not.
    fn take(&mut self, blob: &[u8], referrer: bool) -> Result<(), FetcherError> {
        let budget = if referrer {
            &mut self.referrer_budget
        } else {
            &mut self.budget
        };
        *budget = budget
            .checked_sub(blob.len() as u64)
            .ok_or_else(|| failed("the signatures of the image are too large"))?;
        self.blobs
            .push(base64::engine::general_purpose::STANDARD.encode(blob));
        Ok(())
    }

    /// `take` of a signature of the registry, unless the same one is there.
    fn add_registry(&mut self, blob: &[u8], referrer: bool) -> Result<(), FetcherError> {
        let text = base64::engine::general_purpose::STANDARD.encode(blob);
        if self.blobs[self.registry_from..].contains(&text) {
            return Ok(());
        }
        self.take(blob, referrer)
    }
}

/// The records of the signatures of the manifest the `reference`
/// (`NAME[:TAG]@DIGEST`) names, in `max` bytes at most once encoded.
pub(crate) async fn of(
    service: &RegistryService,
    pool: &Arc<Pool>,
    reference: &str,
    max: u64,
) -> Result<Vec<SignedRecord>, FetcherError> {
    let named = DockerRef::parse_normalized(reference).map_err(bad)?;
    let digest = digest_of(reference)?;
    // (the scopes of registries.d are those of the name, with its tag)
    let named = DockerRef {
        digest: None,
        ..named
    };
    let config =
        RegistriesD::load_configured(service.pull.registries_d.as_deref()).map_err(failed)?;
    let mut found = Found::within(max);
    lookaside(service, &config, &named, &digest.to_string(), &mut found).await?;
    found.registry_from = found.blobs.len();
    if config.use_sigstore_attachments(&named) {
        let taken = referrers(pool, &digest, &mut found).await;
        attachments(pool, &digest, &taken, &mut found).await?;
    }
    Ok(vec![SignedRecord {
        digest: digest.to_string(),
        platform: None,
        signatures: found.blobs,
    }])
}

/// The signatures of `digest` in the lookaside storage of `named`, if it is
/// on the network: `signature-1`, `signature-2`... up to the first that is
/// missing.
async fn lookaside(
    service: &RegistryService,
    config: &RegistriesD,
    named: &DockerRef,
    digest: &str,
    found: &mut Found,
) -> Result<(), FetcherError> {
    let base = config.lookaside_base(named, false).map_err(failed)?;
    if registries_d::file_path(&base).is_some() {
        return Ok(());
    }
    let fetcher = service.url_fetcher();
    for i in 0..registries_d::MAX_LOOKASIDE_SIGNATURES {
        let url = registries_d::lookaside_url(&base, digest, i).map_err(failed)?;
        let mut blob = Vec::new();
        let got = fetcher
            .fetch_opt(&url, found.budget, &mut |chunk| {
                blob.extend_from_slice(chunk);
                Ok(())
            })
            .await
            .map_err(|e| failed(format!("reading signature from {url}: {e}")))?;
        if got.is_none() {
            return Ok(());
        }
        found.add(&blob)?;
    }
    Err(failed(format!(
        "the signature storage has more than {} signatures of {digest}",
        registries_d::MAX_LOOKASIDE_SIGNATURES
    )))
}

/// The signature layers of the referrers of `digest`: the layers of the
/// artifact manifests the registry lists for it (its referrers endpoint, or
/// the index tagged with the digest), those of the signature type only,
/// whose weight (`weight_of`: the strings they have, the annotations,
/// of which the signature itself is one, among them) is `budget` bytes at
/// most together.  Best effort: what the registry does not give, or gives
/// wrong, is left out and said at the debug level, never an error (fewer
/// signatures can only make a policy refuse more).
async fn referred(pool: &Arc<Pool>, digest: &Digest, budget: u64) -> Known {
    let mut known = Known::default();
    let mut held = 0;
    let listing = match pool
        .referrers(
            digest,
            referrers::SIGNATURE_ARTIFACT_TYPE,
            referrers::MAX_SCANNED,
        )
        .await
    {
        Ok(listing) => listing,
        Err(e) => {
            tracing::debug!(
                "The referrers of {digest} were not listed: {}",
                printable(&e.to_string())
            );
            return known;
        }
    };
    let Some(index) = listing.index else {
        return known;
    };
    let index: Index = match serde_json::from_slice(&index) {
        Ok(index) => index,
        Err(e) => {
            tracing::debug!(
                "The referrers of {digest} are not an OCI index: {}",
                printable(&e.to_string())
            );
            return known;
        }
    };
    // (what the bounds leave out is said: a registry that ignores the
    // artifact type asked may list more than is read)
    let listed = index.manifests.len();
    let signatures = index
        .manifests
        .iter()
        .take(referrers::MAX_SCANNED)
        .filter(|r| referrers::is_candidate(r))
        .count();
    if listed > referrers::MAX_SCANNED || signatures > referrers::MAX_MANIFESTS {
        tracing::debug!(
            "The listing of the referrers of {digest} has {listed} descriptors, {signatures} of signatures: only the first {} and {} are read",
            referrers::MAX_SCANNED,
            referrers::MAX_MANIFESTS
        );
    }
    for referrer in referrers::candidates(&index) {
        if known.signatures.len() >= referrers::MAX_LAYERS {
            break;
        }
        let Ok(manifest_digest) = referrer.digest.parse::<Digest>() else {
            tracing::debug!(
                "A referrer of {digest} has no valid digest: {}",
                printable(&referrer.digest)
            );
            continue;
        };
        let artifact = match referrer_manifest(pool, &manifest_digest).await {
            Ok(Some(artifact)) => artifact,
            Ok(None) => continue,
            Err(e) => {
                tracing::debug!(
                    "The referrer {manifest_digest} of {digest} is left out: {}",
                    printable(&e.to_string())
                );
                continue;
            }
        };
        let room = referrers::MAX_LAYERS - known.signatures.len();
        if referrers::signature_layers(&artifact, usize::MAX).count() > room {
            tracing::debug!(
                "The referrer {manifest_digest} of {digest} has more signatures than the {} read: the rest is left out",
                referrers::MAX_LAYERS
            );
        }
        for layer in referrers::signature_layers(&artifact, room) {
            // (what is kept of up to 64 manifests of 4 MiB is bounded by
            // what could be taken: a layer that is not a layer of a digest,
            // or that weighs more than what is left of the budget, is a
            // junk one, left out)
            let weight = weight_of(layer);
            if layer.digest.parse::<Digest>().is_err() || weight > budget - held {
                tracing::debug!(
                    "The signature {} of a referrer of {digest} is left out: it is {weight} bytes, {} left",
                    printable(&layer.digest.chars().take(128).collect::<String>()),
                    budget - held
                );
                continue;
            }
            held += weight;
            known.signatures.push(layer.clone());
        }
    }
    known
}

/// What a layer weighs for what is held of the referrers: all the strings of
/// it that come from the registry (the digest and the media type are not
/// checked when a manifest is read), and what the JSON that frames them
/// takes: a fixed part for the layer, and for each annotation the six
/// bytes of `"k":"v",`.  Written as JSON, a byte takes at most six (a
/// control character), so a document of layers that weigh a budget takes
/// six times it at most.
fn weight_of(layer: &Layer) -> u64 {
    const FRAMING: usize = 128;
    const PAIR: usize = 6;
    let annotations: usize = layer
        .annotations
        .iter()
        .map(|(k, v)| PAIR + k.len() + v.len())
        .sum();
    (FRAMING + layer.digest.len() + layer.media_type.len() + annotations) as u64
}

/// The signatures of `digest` that are OCI referrers, read into `found`;
/// the layers taken.  Best effort like the listing: a layer that is
/// unreadable, or whose claimed size or real bytes do not fit what is left
/// of the budget of the referrers (a junk referrer), is left out (podman skips it), never an
/// error: the budget is an error for the `.sig` tag only.
async fn referrers(pool: &Arc<Pool>, digest: &Digest, found: &mut Found) -> Vec<Layer> {
    let mut taken = Vec::new();
    for layer in referred(pool, digest, found.referrer_budget)
        .await
        .signatures
    {
        let signature = match referrer_layer(pool, &layer, found.referrer_budget).await {
            Ok(Some(signature)) => signature,
            Ok(None) => {
                tracing::debug!(
                    "The signature {} of a referrer of {digest} is left out: its size {} does not fit the {} bytes left",
                    printable(&layer.digest),
                    layer.size,
                    found.referrer_budget
                );
                continue;
            }
            Err(e) => {
                tracing::debug!(
                    "The signature {} of a referrer of {digest} is left out: {}",
                    printable(&layer.digest),
                    printable(&e.to_string())
                );
                continue;
            }
        };
        match found.add_registry(&signature.to_blob(), true) {
            Ok(()) => taken.push(layer),
            Err(e) => tracing::debug!(
                "The signature {} of a referrer of {digest} is left out: {}",
                printable(&layer.digest),
                printable(&e.to_string())
            ),
        }
    }
    taken
}

/// What the registry has of the referrers of the manifest `reference`
/// (`NAME@DIGEST`) names, as the JSON of a [`Known`]: no payload is read.
pub(crate) async fn known(
    pool: &Arc<Pool>,
    reference: &str,
    max: u64,
) -> Result<Vec<u8>, FetcherError> {
    let digest = digest_of(reference)?;
    // (the weight counts the strings and their framing, which written as
    // JSON take six times it at most, and the document its own framing)
    let budget = (max / 6).saturating_sub(64);
    let bytes = serde_json::to_vec(&referred(pool, &digest, budget).await).map_err(failed)?;
    if bytes.len() as u64 > max {
        return Err(FetcherError::unavailable(format!(
            "{reference}: the referrers are too large"
        )));
    }
    Ok(bytes)
}

fn digest_of(reference: &str) -> Result<Digest, FetcherError> {
    DockerRef::parse_normalized(reference)
        .map_err(bad)?
        .digest
        .as_deref()
        .and_then(|d| d.parse().ok())
        .ok_or_else(|| bad("the reference names no digest"))
}

/// The artifact manifest of the referrer `digest` (read by it, so what
/// comes is checked against it), None when it is not a manifest.
async fn referrer_manifest(
    pool: &Arc<Pool>,
    digest: &Digest,
) -> Result<Option<Artifact>, FetcherError> {
    let found = pool
        .manifest_opt(&digest.to_string(), MAX_MANIFEST_SIZE)
        .await
        .map_err(failed)?;
    let Some((body, _)) = found else {
        return Ok(None);
    };
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| failed(format!("not an artifact manifest: {e}")))
}

/// The signature in `layer` of a referrer, checked against its digest;
/// None when it is larger than the `budget`.
async fn referrer_layer(
    pool: &Arc<Pool>,
    layer: &Layer,
    budget: u64,
) -> Result<Option<Signature>, FetcherError> {
    let digest: Digest = layer.digest.parse().map_err(failed)?;
    if layer.size > budget {
        return Ok(None);
    }
    let payload = payload_of(pool, &digest, layer.size).await?;
    Ok(Some(Signature::Sigstore(Sigstore {
        mime_type: layer.media_type.clone(),
        payload,
        annotations: layer.annotations.clone(),
    })))
}

/// The blob `digest` of `size` bytes, checked against its digest.
async fn payload_of(pool: &Arc<Pool>, digest: &Digest, size: u64) -> Result<Vec<u8>, FetcherError> {
    let mut payload = Vec::new();
    pool.blob(digest, size, &mut |chunk| {
        payload.extend_from_slice(chunk);
        Ok(())
    })
    .await
    .map_err(failed)?;
    if Digest::of(digest.alg(), &payload) != *digest {
        return Err(failed(format!("{digest} is not what it says")));
    }
    Ok(payload)
}

/// The sigstore attachments of `digest`: the layers of the manifest tagged
/// `ALGO-HEX.sig` in the repository, if it has one, but those that are
/// `taken` already as referrers.
async fn attachments(
    pool: &Arc<Pool>,
    digest: &Digest,
    taken: &[Layer],
    found: &mut Found,
) -> Result<(), FetcherError> {
    let tag = format!("{}.sig", digest.to_string().replacen(':', "-", 1));
    // (a sha512 manifest has no such tag: the registry would answer that the
    // tag is invalid, which is no reason to read no signature at all)
    if tag.len() > MAX_TAG {
        tracing::debug!("{digest} has no cosign tag: it would be longer than {MAX_TAG} characters");
        return Ok(());
    }
    let Some((body, _)) = pool
        .manifest_opt(&tag, MAX_MANIFEST_SIZE)
        .await
        .map_err(failed)?
    else {
        return Ok(());
    };
    let manifest: OciManifest = serde_json::from_slice(&body)
        .map_err(|e| failed(format!("invalid sigstore attachment manifest: {e}")))?;
    if manifest.layers.len() > MAX_ATTACHMENTS {
        return Err(failed("too many sigstore attachments"));
    }
    for layer in manifest.layers {
        let size = u64::try_from(layer.size).ok();
        let annotations: std::collections::BTreeMap<_, _> = layer.annotations.into_iter().collect();
        let same = |t: &Layer| {
            t.digest == layer.digest.to_string()
                && t.media_type == layer.media_type
                && Some(t.size) == size
                && t.annotations == annotations
        };
        if taken.iter().any(same) {
            continue;
        }
        let size = size.filter(|&n| n <= found.budget).ok_or_else(|| {
            failed(format!(
                "the sigstore attachment {} is too large",
                layer.digest
            ))
        })?;
        let payload = payload_of(pool, &layer.digest, size).await?;
        let signature = Signature::Sigstore(Sigstore {
            mime_type: layer.media_type,
            payload,
            annotations,
        });
        found.add_registry(&signature.to_blob(), false)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::pool::tests::{data_and_reply, pool_answering, reply, Frames};
    use crate::net::proto::{Kind, Request};
    use std::collections::HashMap;
    use velarx_signature::referrers::{
        artifact_for, layer_of, Subject, MANIFEST_MEDIA_TYPE, SIGNATURE_ARTIFACT_TYPE,
    };
    use velarx_signature::sigstore::SIGSTORE_MEDIA_TYPE;
    use velarx_types::digest::Algorithm;

    fn signature(payload: &str, annotation: &str) -> Sigstore {
        Sigstore {
            mime_type: SIGSTORE_MEDIA_TYPE.into(),
            payload: payload.as_bytes().to_vec(),
            annotations: [("sig".to_string(), annotation.to_string())].into(),
        }
    }

    fn subject() -> (Digest, Subject) {
        let digest = Digest::of(Algorithm::Sha256, b"the image");
        let subject = Subject {
            media_type: MANIFEST_MEDIA_TYPE.into(),
            digest: digest.to_string(),
            size: 9,
        };
        (digest, subject)
    }

    /// What a registry has: manifests by reference, blobs by digest, and
    /// its listing of referrers (None: no endpoint; Some(Err): it fails).
    #[derive(Default, Clone)]
    struct Registry {
        manifests: HashMap<String, Vec<u8>>,
        blobs: HashMap<String, Vec<u8>>,
        listing: Option<Result<Vec<u8>, ()>>,
    }

    fn descriptor(artifact_type: &str, body: &[u8]) -> serde_json::Value {
        serde_json::json!({
            "mediaType": MANIFEST_MEDIA_TYPE,
            "digest": Digest::of(Algorithm::Sha256, body).to_string(),
            "size": body.len(),
            "artifactType": artifact_type,
        })
    }

    impl Registry {
        /// A referrer of `subject` that holds `signatures`, listed.
        fn refer(&mut self, signatures: &[&Sigstore]) -> serde_json::Value {
            let (_, subject) = subject();
            let (mut body, _) = artifact_for(&subject, &layer_of(signatures[0]).unwrap()).unwrap();
            if signatures.len() > 1 {
                let mut value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                value["layers"] = signatures
                    .iter()
                    .map(|s| serde_json::to_value(layer_of(s).unwrap()).unwrap())
                    .collect();
                body = serde_json::to_vec(&value).unwrap();
            }
            for s in signatures {
                self.blobs
                    .insert(layer_of(s).unwrap().digest, s.payload.clone());
            }
            let d = descriptor(SIGNATURE_ARTIFACT_TYPE, &body);
            self.manifests
                .insert(d["digest"].as_str().unwrap().into(), body);
            d
        }

        /// A referrer of the subject whose only layer is `layer` (its blob
        /// is not kept), listed.
        fn refer_layer(&mut self, layer: Layer) -> serde_json::Value {
            let (_, subject) = subject();
            let (body, _) = artifact_for(&subject, &layer).unwrap();
            let d = descriptor(SIGNATURE_ARTIFACT_TYPE, &body);
            self.manifests
                .insert(d["digest"].as_str().unwrap().into(), body);
            d
        }

        fn list(&mut self, descriptors: Vec<serde_json::Value>) {
            let index = serde_json::json!({"schemaVersion": 2, "manifests": descriptors});
            self.listing = Some(Ok(serde_json::to_vec(&index).unwrap()));
        }

        /// The cosign tag of the image, with `signatures` as layers.
        fn tag(&mut self, signatures: &[&Sigstore]) {
            let (digest, _) = subject();
            let layers: Vec<_> = signatures
                .iter()
                .map(|s| {
                    self.blobs
                        .insert(layer_of(s).unwrap().digest, s.payload.clone());
                    serde_json::to_value(layer_of(s).unwrap()).unwrap()
                })
                .collect();
            let manifest = serde_json::json!({
                "schemaVersion": 2,
                "config": {"mediaType": "x", "digest": Digest::of(Algorithm::Sha256, b"c").to_string(), "size": 1},
                "layers": layers,
            });
            self.manifests.insert(
                format!("sha256-{}.sig", digest.hex()),
                serde_json::to_vec(&manifest).unwrap(),
            );
        }

        fn frames(&self, request: &Request) -> Frames {
            let missing = || {
                vec![(
                    Kind::Error,
                    br#"{"kind":"missing","status":404,"message":"no"}"#.to_vec(),
                    Vec::new(),
                )]
            };
            match request {
                Request::Referrers { .. } => match &self.listing {
                    None => vec![(Kind::Reply, br#"{"served":false}"#.to_vec(), Vec::new())],
                    Some(Ok(index)) => data_and_reply(index, br#"{"served":true}"#),
                    Some(Err(())) => vec![(
                        Kind::Error,
                        br#"{"kind":"failed","status":500,"message":"broken"}"#.to_vec(),
                        Vec::new(),
                    )],
                },
                Request::Manifest { reference } => match self.manifests.get(reference) {
                    Some(body) => data_and_reply(body, &reply()),
                    None => missing(),
                },
                Request::Blob { digest, .. } => match self.blobs.get(&digest.to_string()) {
                    Some(body) => data_and_reply(body, &reply()),
                    None => missing(),
                },
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    /// What the signature step finds in `registry`, and what was asked.
    async fn found_in(registry: Registry) -> (Vec<Vec<u8>>, Vec<Request>) {
        found_with(registry, u64::MAX / 4).await.unwrap()
    }

    async fn found_with(
        registry: Registry,
        budget: u64,
    ) -> Result<(Vec<Vec<u8>>, Vec<Request>), FetcherError> {
        found_for(registry, subject().0, budget, budget).await
    }

    async fn found_for(
        registry: Registry,
        digest: Digest,
        budget: u64,
        referrer_budget: u64,
    ) -> Result<(Vec<Vec<u8>>, Vec<Request>), FetcherError> {
        let (pool, asked) = pool_answering(move |r| registry.frames(r)).await;
        let mut found = Found {
            budget,
            referrer_budget,
            ..Found::within(0)
        };
        let taken = referrers(&pool, &digest, &mut found).await;
        attachments(&pool, &digest, &taken, &mut found).await?;
        let blobs = found
            .blobs
            .iter()
            .map(|b| base64::engine::general_purpose::STANDARD.decode(b).unwrap())
            .collect();
        let asked: Vec<Request> = std::mem::take(&mut asked.lock().unwrap());
        Ok((blobs, asked))
    }

    fn blob_of(signature: &Sigstore) -> Vec<u8> {
        Signature::Sigstore(signature.clone()).to_blob()
    }

    fn blob_requests(asked: &[Request]) -> usize {
        asked
            .iter()
            .filter(|r| matches!(r, Request::Blob { .. }))
            .count()
    }

    /// A signature that is a referrer is found; a referrer of another
    /// artifact type (an SBOM) is not even read.
    #[tokio::test]
    async fn a_signature_referrer_is_found_and_another_artifact_is_not_read() {
        let mut registry = Registry::default();
        let sig = signature("payload", "one");
        let spdx_body = b"{\"layers\":[]}";
        let spdx = descriptor("application/spdx+json", spdx_body);
        let d = registry.refer(&[&sig]);
        registry.list(vec![spdx.clone(), d]);
        let (blobs, asked) = found_in(registry).await;
        assert_eq!(blobs, [blob_of(&sig)]);
        let spdx = spdx["digest"].as_str().unwrap();
        assert!(!asked.iter().any(|r| format!("{r:?}").contains(spdx)));
    }

    /// Only the layers of the signature media type are signatures.
    #[tokio::test]
    async fn only_the_signature_layers_of_a_referrer_are_read() {
        let mut registry = Registry::default();
        let sig = signature("payload", "one");
        let d = registry.refer(&[&sig]);
        let mut body: serde_json::Value =
            serde_json::from_slice(&registry.manifests[d["digest"].as_str().unwrap()]).unwrap();
        body["layers"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "mediaType": "application/vnd.dsse.envelope.v1+json",
                "digest": Digest::of(Algorithm::Sha256, b"envelope").to_string(),
                "size": 8,
            }));
        let body = serde_json::to_vec(&body).unwrap();
        let d = descriptor(SIGNATURE_ARTIFACT_TYPE, &body);
        registry
            .manifests
            .insert(d["digest"].as_str().unwrap().into(), body);
        registry.list(vec![d]);
        let (blobs, asked) = found_in(registry).await;
        assert_eq!(blobs, [blob_of(&sig)]);
        assert_eq!(blob_requests(&asked), 1);
    }

    /// The same signature in two referrers (a cosign-shaped manifest and
    /// ours differ in their config) is one signature.
    #[tokio::test]
    async fn the_same_signature_in_two_referrers_is_one() {
        let mut registry = Registry::default();
        let sig = signature("payload", "one");
        let first = registry.refer(&[&sig]);
        let mut cosign: serde_json::Value =
            serde_json::from_slice(&registry.manifests[first["digest"].as_str().unwrap()]).unwrap();
        cosign["config"] = serde_json::json!({
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": Digest::of(Algorithm::Sha256, b"{\"c\":1}").to_string(),
            "size": 7,
        });
        let body = serde_json::to_vec(&cosign).unwrap();
        let second = descriptor(SIGNATURE_ARTIFACT_TYPE, &body);
        registry
            .manifests
            .insert(second["digest"].as_str().unwrap().into(), body);
        registry.list(vec![first, second]);
        let (blobs, _) = found_in(registry).await;
        assert_eq!(blobs, [blob_of(&sig)]);
    }

    /// A signature in the referrers and in the cosign tag is judged once
    /// and downloaded once; another one of the tag is found too.
    #[tokio::test]
    async fn a_signature_in_both_layouts_is_found_and_downloaded_once() {
        let mut registry = Registry::default();
        let both = signature("payload", "one");
        let only_tag = signature("payload2", "two");
        let d = registry.refer(&[&both]);
        registry.list(vec![d]);
        registry.tag(&[&both, &only_tag]);
        let (blobs, asked) = found_in(registry).await;
        assert_eq!(blobs, [blob_of(&both), blob_of(&only_tag)]);
        assert_eq!(blob_requests(&asked), 2);
    }

    /// A signature that differs by its annotations (another signature of
    /// the same payload) is another signature, in both layouts.
    #[tokio::test]
    async fn a_signature_of_the_same_payload_with_another_annotation_is_another() {
        let mut registry = Registry::default();
        let one = signature("payload", "one");
        let two = signature("payload", "two");
        let d = registry.refer(&[&one]);
        registry.list(vec![d]);
        registry.tag(&[&two]);
        let (blobs, _) = found_in(registry).await;
        assert_eq!(blobs, [blob_of(&one), blob_of(&two)]);
    }

    /// A referrer whose manifest is not the bytes its digest says is left
    /// out: the registry answers the digest of one signature with the
    /// manifest of another, and the good one is still found.
    #[tokio::test]
    async fn a_referrer_that_is_not_what_its_digest_says_is_left_out() {
        let mut registry = Registry::default();
        let lied = signature("lied", "l");
        let good = signature("good", "g");
        let lied_d = registry.refer(&[&lied]);
        let other = registry.refer(&[&signature("other", "o")]);
        let good_d = registry.refer(&[&good]);
        // (the bytes served for the digest of `lied` are those of another)
        registry.manifests.insert(
            lied_d["digest"].as_str().unwrap().into(),
            registry.manifests[other["digest"].as_str().unwrap()].clone(),
        );
        registry.list(vec![lied_d, good_d]);
        let (blobs, _) = found_in(registry).await;
        assert_eq!(blobs, [blob_of(&good)]);
    }

    /// A payload that is not what its descriptor says is left out; a
    /// manifest that is missing or is not an artifact is left out.
    #[tokio::test]
    async fn a_payload_that_is_not_what_its_digest_says_is_left_out() {
        let mut registry = Registry::default();
        let bad = signature("bad", "b");
        let good = signature("good", "g");
        let bad_d = registry.refer(&[&bad]);
        let good_d = registry.refer(&[&good]);
        registry
            .blobs
            .insert(layer_of(&bad).unwrap().digest, b"xxx".to_vec());
        let junk = b"not json".to_vec();
        let junk_d = descriptor(SIGNATURE_ARTIFACT_TYPE, &junk);
        registry
            .manifests
            .insert(junk_d["digest"].as_str().unwrap().into(), junk);
        let missing = descriptor(SIGNATURE_ARTIFACT_TYPE, b"missing");
        registry.list(vec![missing, junk_d, bad_d, good_d]);
        let (blobs, _) = found_in(registry).await;
        assert_eq!(blobs, [blob_of(&good)]);
    }

    /// A listing that fails, or is not an index, gives no referrers and no
    /// error: the cosign tag is still read.
    #[tokio::test]
    async fn a_listing_that_fails_does_not_stop_the_cosign_tag() {
        let sig = signature("payload", "one");
        for listing in [
            Some(Err(())),
            Some(Ok(b"[1,2]".to_vec())),
            Some(Ok(b"junk".to_vec())),
        ] {
            let mut registry = Registry::default();
            registry.tag(&[&sig]);
            registry.listing = listing;
            let (blobs, _) = found_in(registry).await;
            assert_eq!(blobs, [blob_of(&sig)]);
        }
    }

    /// A registry with no endpoint is read by the tag schema, the tag of
    /// which is the digest with a dash.
    #[tokio::test]
    async fn a_registry_without_the_endpoint_is_read_by_the_tag_schema() {
        let mut registry = Registry::default();
        let sig = signature("payload", "one");
        let d = registry.refer(&[&sig]);
        let (digest, _) = subject();
        let index = serde_json::json!({"schemaVersion": 2, "manifests": [d]});
        registry.manifests.insert(
            format!("sha256-{}", digest.hex()),
            serde_json::to_vec(&index).unwrap(),
        );
        let (blobs, asked) = found_in(registry).await;
        assert_eq!(blobs, [blob_of(&sig)]);
        assert!(matches!(asked[0], Request::Referrers { .. }));
    }

    /// No more than 512 signature layers are tried, and no more than 64
    /// referrers read.
    #[tokio::test]
    async fn the_referrers_read_are_bounded() {
        let mut registry = Registry::default();
        let many: Vec<Sigstore> = (0..referrers::MAX_LAYERS + 10)
            .map(|i| signature(&format!("p{i}"), "x"))
            .collect();
        let refs: Vec<&Sigstore> = many.iter().collect();
        let d = registry.refer(&refs);
        registry.list(vec![d]);
        let (blobs, asked) = found_in(registry).await;
        assert_eq!(blobs.len(), referrers::MAX_LAYERS);
        assert_eq!(blob_requests(&asked), referrers::MAX_LAYERS);

        let mut registry = Registry::default();
        let descriptors: Vec<_> = (0..referrers::MAX_MANIFESTS + 10)
            .map(|i| {
                let d = registry.refer(&[&signature(&format!("q{i}"), "x")]);
                d
            })
            .collect();
        registry.list(descriptors);
        let (blobs, _) = found_in(registry).await;
        assert_eq!(blobs.len(), referrers::MAX_MANIFESTS);
    }

    /// The byte budget of the signatures is an error for the cosign tag
    /// only: the signatures of the referrers that do not fit are left out.
    #[tokio::test]
    async fn the_signatures_larger_than_the_budget_are_an_error_for_the_tag_only() {
        let sig = signature("payload of some size", "one");
        let mut registry = Registry::default();
        registry.tag(&[&sig]);
        assert!(found_with(registry, 5).await.is_err());

        let mut registry = Registry::default();
        let d = registry.refer(&[&sig]);
        registry.list(vec![d]);
        let (blobs, _) = found_with(registry, 5).await.unwrap();
        assert!(blobs.is_empty());
    }

    /// One junk referrer (a layer that claims 2^60 bytes, one that is larger
    /// once its annotations are in) does not refuse the image: the
    /// signatures that fit, of the referrers and of the tag, are found.
    #[tokio::test]
    async fn a_junk_referrer_does_not_refuse_the_image() {
        let good = signature("good", "g");
        let tagged = signature("tagged", "t");
        let mut registry = Registry::default();
        let mut huge = layer_of(&signature("huge", "h")).unwrap();
        huge.size = 1 << 60;
        let junk = registry.refer_layer(huge);
        // (its payload is small, and its annotations make the blob larger
        // than what is left)
        let fat = Sigstore {
            annotations: [("sig".to_string(), "f".repeat(1000))].into(),
            ..signature("fat", "f")
        };
        let fat_d = registry.refer(&[&fat]);
        let good_d = registry.refer(&[&good]);
        registry.list(vec![junk, fat_d, good_d]);
        registry.tag(&[&tagged]);
        let (blobs, _) = found_for(
            registry,
            subject().0,
            blob_of(&tagged).len() as u64,
            // (the junk and the good layer fit, the fat one does not)
            800,
        )
        .await
        .unwrap();
        assert_eq!(blobs, [blob_of(&good), blob_of(&tagged)]);
    }

    /// A signature of the cosign tag that a referrer has taken is not
    /// judged again against what is left of the budget.
    #[tokio::test]
    async fn a_signature_taken_as_a_referrer_is_not_a_budget_error_in_the_tag() {
        let sig = signature("payload", "one");
        let mut registry = Registry::default();
        let d = registry.refer(&[&sig]);
        registry.list(vec![d]);
        registry.tag(&[&sig]);
        let (blobs, _) = found_for(registry, subject().0, 0, 1000).await.unwrap();
        assert_eq!(blobs, [blob_of(&sig)]);
    }

    /// Referrers that use all their budget leave the whole of the budget of the
    /// cosign tag to it: many legitimate signatures (a bundle is some KiB
    /// each) cannot make a signature of the tag "too large".
    #[tokio::test]
    async fn many_referrers_do_not_starve_the_cosign_tag() {
        let mut registry = Registry::default();
        let many: Vec<Sigstore> = (0..20)
            .map(|i| signature(&format!("payload number {i}"), "x"))
            .collect();
        let refs: Vec<&Sigstore> = many.iter().collect();
        let d = registry.refer(&refs);
        registry.list(vec![d]);
        let tagged = signature("the signature of the tag", "t");
        registry.tag(&[&tagged]);
        // (the referrers take what their budget lets them, the tag its own)
        let referrers_may = blob_of(&many[0]).len() as u64 * 3;
        let (blobs, _) = found_for(
            registry,
            subject().0,
            blob_of(&tagged).len() as u64,
            referrers_may,
        )
        .await
        .unwrap();
        assert!(blobs.contains(&blob_of(&tagged)));
        assert!(blobs.len() >= 2 && blobs.len() < 21, "{}", blobs.len());
    }

    /// Signatures that fill both budgets still make an answer of `max`
    /// bytes: the base64 and the framing of what is found fit, so that
    /// all the signatures are not lost for the few bytes the last one took.
    #[test]
    fn what_fills_both_budgets_is_an_answer_that_fits() {
        let max = 1 << 20;
        let mut found = Found::within(max);
        let (tag, referred) = (found.budget, found.referrer_budget);
        // (as many small signatures as are read: 128 of the tag, 512 of
        // the referrers, each one different)
        for (n, referrer, budget) in [(128u64, false, tag), (512, true, referred)] {
            for i in 0..n {
                let mut blob = vec![(n % 251) as u8; (budget / n) as usize];
                blob[..8].copy_from_slice(&i.to_be_bytes());
                found.take(&blob, referrer).unwrap();
            }
        }
        assert!(found.budget < 128 && found.referrer_budget < 512);
        let record = SignedRecord {
            digest: Digest::of(Algorithm::Sha256, b"m").to_string(),
            platform: None,
            signatures: found.blobs,
        };
        assert!(SignedRecord::encoded([record], max).is_some());
    }

    /// What is kept of the referrers is bounded by the budget of the
    /// referrers: a layer whose annotations alone do not fit it is left out
    /// as read, and the layers kept hold no more than it together.
    #[tokio::test]
    async fn the_layers_kept_of_the_referrers_hold_no_more_than_the_budget() {
        let big = |n: usize, i: usize| Sigstore {
            annotations: [("sig".to_string(), format!("{i}{}", "a".repeat(n)))].into(),
            ..signature(&format!("payload {i}"), "x")
        };
        let mut registry = Registry::default();
        let huge = big(100_000, 0);
        let smalls: Vec<Sigstore> = (1..=20).map(|i| big(95, i)).collect();
        let mut refs: Vec<&Sigstore> = vec![&huge];
        refs.extend(smalls.iter());
        let d = registry.refer(&refs);
        registry.list(vec![d]);
        let (pool, _) = pool_answering(move |r| registry.frames(r)).await;
        let kept = referred(&pool, &subject().0, 1000).await.signatures;
        assert!(!kept.is_empty() && kept.len() < 20, "{}", kept.len());
        assert!(kept.iter().map(weight_of).sum::<u64>() <= 1000);
        assert!(kept.iter().all(|l| weight_of(l) < 1000));
    }

    /// The strings of a layer come from the registry, and the digest and the
    /// media type are not checked when the manifest is read: a layer with no
    /// annotations and a megabyte of "digest" is not a layer of a digest and
    /// weighs what it is, so that eight such referrers are not eight
    /// megabytes held (nor sent on).
    #[tokio::test]
    async fn a_layer_with_a_huge_digest_or_media_type_is_not_kept() {
        let mut registry = Registry::default();
        let mut descriptors = Vec::new();
        for i in 0..8 {
            let mut layer = layer_of(&signature(&format!("p{i}"), "x")).unwrap();
            layer.annotations.clear();
            if i % 2 == 0 {
                layer.digest = format!("sha256:{}", "a".repeat(1 << 20));
            } else {
                layer.media_type = SIGSTORE_MEDIA_TYPE.to_string();
                layer.digest = "x".repeat(1 << 20);
            }
            descriptors.push(registry.refer_layer(layer));
        }
        // (and one that is not a digest, which weighs little)
        let mut junk = layer_of(&signature("junk", "x")).unwrap();
        junk.digest = "not a digest".into();
        descriptors.push(registry.refer_layer(junk));
        // (one that is a digest and weighs little is kept)
        let good = signature("good", "g");
        descriptors.push(registry.refer(&[&good]));
        registry.list(descriptors);
        let (pool, _) = pool_answering(move |r| registry.frames(r)).await;
        let kept = referred(&pool, &subject().0, 1000).await.signatures;
        assert_eq!(kept, [layer_of(&good).unwrap()]);
        assert!(kept.iter().map(weight_of).sum::<u64>() <= 1000);
    }

    /// The answer of `known` fits `max` when the layers the registry lists
    /// are full of what takes most room written as JSON (control characters,
    /// six bytes each, in many annotations, whose keys and empty values
    /// count by their bytes and their framing): what does not fit the budget
    /// is left out, and what is kept is sent.
    #[tokio::test]
    async fn the_document_of_the_referrers_fits_what_may_be_sent() {
        let mut registry = Registry::default();
        let many: Vec<Sigstore> = (0..40u32)
            .map(|i| Sigstore {
                annotations: (0..30u32)
                    .map(|k| {
                        (
                            format!("\u{1}{}{i}", char::from_u32(k + 1).unwrap()),
                            "\u{2}".repeat(7),
                        )
                    })
                    .chain([("sig".to_string(), "\u{1}".repeat(20))])
                    .collect(),
                ..signature(&format!("p{i}"), "x")
            })
            .collect();
        let refs: Vec<&Sigstore> = many.iter().collect();
        let d = registry.refer(&refs);
        registry.list(vec![d]);
        let (pool, _) = pool_answering(move |r| registry.frames(r)).await;
        let max = 8000;
        let reference = format!("registry.invalid/r@{}", subject().0);
        let bytes = known(&pool, &reference, max).await.unwrap();
        assert!(bytes.len() as u64 <= max, "{}", bytes.len());
        let known: Known = serde_json::from_slice(&bytes).unwrap();
        assert!(!known.signatures.is_empty());
    }

    /// One layer with thousands of keys of control characters and empty values
    /// weighs more than they count by their bytes (each pair takes six bytes of
    /// JSON besides): the layer is left out, and what is sent fits `max`.
    #[tokio::test]
    async fn a_layer_of_many_empty_annotations_does_not_make_the_document_too_large() {
        let mut registry = Registry::default();
        let bad = Sigstore {
            annotations: (0..3000u32)
                .map(|k| {
                    let c = |n: u32| char::from_u32(1 + (k >> n & 15)).unwrap();
                    (format!("{}{}{}", c(0), c(4), c(8)), String::new())
                })
                .collect(),
            ..signature("bad", "x")
        };
        assert_eq!(bad.annotations.len(), 3000);
        let d = registry.refer(&[&bad]);
        registry.list(vec![d]);
        let (pool, _) = pool_answering(move |r| registry.frames(r)).await;
        let reference = format!("registry.invalid/r@{}", subject().0);
        let bytes = known(&pool, &reference, 64000).await.unwrap();
        assert!(bytes.len() <= 64000, "{}", bytes.len());
        let known: Known = serde_json::from_slice(&bytes).unwrap();
        assert!(known.signatures.is_empty());
    }

    /// What a test says at the debug level, while the guard lives.
    fn said_here() -> (
        Arc<std::sync::Mutex<Vec<u8>>>,
        tracing::subscriber::DefaultGuard,
    ) {
        #[derive(Clone)]
        struct Said(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Said {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Said {
            type Writer = Said;
            fn make_writer(&'a self) -> Said {
                self.clone()
            }
        }
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(Said(lines.clone()))
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .finish(),
        );
        (lines, guard)
    }

    /// What the bounds leave out of a listing is said at the debug level:
    /// more manifests of signatures than are read, more descriptors than are
    /// looked at, more layers in a manifest than are taken; a listing that
    /// is all read says nothing.
    #[test]
    fn what_the_bounds_leave_out_of_a_listing_is_said() {
        // (what is said is a process-wide thing: a child process of its own)
        velarx_base::testing::in_child(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let (lines, _guard) = said_here();
                    let said = || String::from_utf8_lossy(&lines.lock().unwrap()).into_owned();
                    let mut registry = Registry::default();
                    let descriptors: Vec<_> = (0..referrers::MAX_MANIFESTS + 1)
                        .map(|i| registry.refer(&[&signature(&format!("q{i}"), "x")]))
                        .collect();
                    registry.list(descriptors);
                    let (blobs, _) = found_in(registry).await;
                    assert_eq!(blobs.len(), referrers::MAX_MANIFESTS);
                    assert!(said().contains("are read"), "{}", said());

                    lines.lock().unwrap().clear();
                    let mut registry = Registry::default();
                    let many: Vec<Sigstore> = (0..referrers::MAX_LAYERS + 1)
                        .map(|i| signature(&format!("p{i}"), "x"))
                        .collect();
                    let refs: Vec<&Sigstore> = many.iter().collect();
                    let d = registry.refer(&refs);
                    registry.list(vec![d]);
                    let (blobs, _) = found_in(registry).await;
                    assert_eq!(blobs.len(), referrers::MAX_LAYERS);
                    assert!(said().contains("the rest is left out"), "{}", said());

                    lines.lock().unwrap().clear();
                    let mut registry = Registry::default();
                    let d = registry.refer(&[&signature("one", "x")]);
                    registry.list(vec![d]);
                    let (blobs, _) = found_in(registry).await;
                    assert_eq!(blobs.len(), 1);
                    assert!(
                        !said().contains("left out") && !said().contains("are read"),
                        "{}",
                        said()
                    );
                })
        });
    }

    /// No manifest of a referrer is read once the layers are as many as
    /// they may be.
    #[tokio::test]
    async fn no_referrer_is_read_after_the_layers_are_enough() {
        let mut registry = Registry::default();
        let many: Vec<Sigstore> = (0..referrers::MAX_LAYERS)
            .map(|i| signature(&format!("p{i}"), "x"))
            .collect();
        let refs: Vec<&Sigstore> = many.iter().collect();
        let first = registry.refer(&refs);
        let second = registry.refer(&[&signature("more", "m")]);
        registry.list(vec![first, second.clone()]);
        let (blobs, asked) = found_in(registry).await;
        assert_eq!(blobs.len(), referrers::MAX_LAYERS);
        let second = second["digest"].as_str().unwrap();
        assert!(!asked.iter().any(|r| format!("{r:?}").contains(second)));
    }

    /// A sha512 manifest has no cosign tag (`sha512-` and its 128 digits is
    /// not a tag): it is not asked for, and the referrers are read.
    #[tokio::test]
    async fn the_cosign_tag_of_a_sha512_is_not_asked() {
        let digest = Digest::of(Algorithm::Sha512, b"the image");
        let (pool, asked) = pool_answering(|request| match request {
            Request::Referrers { .. } => {
                vec![(Kind::Reply, br#"{"served":false}"#.to_vec(), Vec::new())]
            }
            Request::Manifest { reference } if reference.len() > 128 => vec![(
                Kind::Error,
                br#"{"kind":"failed","status":400,"message":"invalid tag"}"#.to_vec(),
                Vec::new(),
            )],
            Request::Manifest { .. } => vec![(
                Kind::Error,
                br#"{"kind":"missing","status":404,"message":"no"}"#.to_vec(),
                Vec::new(),
            )],
            other => panic!("unexpected {other:?}"),
        })
        .await;
        let mut found = Found {
            blobs: Vec::new(),
            budget: u64::MAX / 4,
            referrer_budget: u64::MAX / 4,
            registry_from: 0,
        };
        let taken = referrers(&pool, &digest, &mut found).await;
        attachments(&pool, &digest, &taken, &mut found)
            .await
            .unwrap();
        assert!(found.blobs.is_empty());
        let asked = asked.lock().unwrap();
        assert!(asked.iter().any(|r| matches!(r, Request::Manifest { .. })));
        assert!(!asked
            .iter()
            .any(|r| matches!(r, Request::Manifest { reference } if reference.len() > 128)));
    }
}
