// SPDX-License-Identifier: Apache-2.0
//! Signed pushes: the sigstore attachment a push writes, pulled back under a
//! sigstoreSigned policy; a tampered manifest, an unsigned push and a push
//! with nowhere to put the signature; the instances and the index of a list.

use crate::common::*;
use std::sync::Arc;
use velarx_config::PullConfig;
use velarx_core::services::{AddOptions, ListPushOptions, PushOptions, SignatureJudging};
use velarx_signature::sign::{KeyFiles, Signer};
use velarx_signature::sigstore::{self, TrustRoot};
use velarx_types::OciManifest;

/// A key made by `skopeo generate-sigstore-key` with the passphrase `secret`.
const KEY: &str = "-----BEGIN ENCRYPTED COSIGN PRIVATE KEY-----
eyJrZGYiOnsibmFtZSI6InNjcnlwdCIsInBhcmFtcyI6eyJOIjo2NTUzNiwiciI6
OCwicCI6MX0sInNhbHQiOiJ2V1pEcTlQNUFLemZ0V0JhYjBhZzlCY1BHM2cva3ht
RGZSdUhNNG5MdUlZPSJ9LCJjaXBoZXIiOnsibmFtZSI6Im5hY2wvc2VjcmV0Ym94
Iiwibm9uY2UiOiJnSlJ5MjJJYzRrNUdYS0pmT1JUVGFtb0JFQi9aNU0vZiJ9LCJj
aXBoZXJ0ZXh0IjoiRzk3ZWZTUXhjQlNBdEFWOUQ3VXZmOGdKckw0a1pNTitSMnBi
T2lydUNLTVB4VlZ6OFlNUW0wOThIamNqMEZnVCsyZnBVOU5zT012MDA5b0tQbnFt
ZUxrU1pLcnZ1N0QrQlZoMXFYRHBUcGx3N0VLWHNXRFZjNVVCWW1JSys1Vll6K1Jm
R3Qya25HZzQ3WXRUQXNKQVRnQ1dCYkprb3BLb0NNQzJHQlJpRGxVMk9YWEdGUTNk
WDdpbXJsR1pqUi9hQ1VMTXE2aGdsTGdXeFE9PSJ9
-----END ENCRYPTED COSIGN PRIVATE KEY-----
";
const PUBLIC: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEjRMvLZLP+3IgpEbDgdtuZjXJ7pLb
QSGFaQFE7Zydj1mCzfDh04I5w3jAN/qNAPyq+1IDO890Q8MinNL9NNNEuQ==
-----END PUBLIC KEY-----
";

pub fn signer() -> Arc<Signer> {
    Arc::new(
        Signer::load(&KeyFiles {
            key: KEY.as_bytes().to_vec(),
            passphrase: b"secret".to_vec(),
        })
        .unwrap(),
    )
}

/// The configuration of a service that finds sigstore attachments and
/// requires the key's signature of `scope`: its directories, written by
/// `allow`.
pub struct Dirs {
    dir: tempfile::TempDir,
}

impl Dirs {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("registries.d")).unwrap();
        std::fs::write(dir.path().join("key.pub"), PUBLIC).unwrap();
        std::fs::write(
            dir.path().join("policy.json"),
            r#"{"default":[{"type":"insecureAcceptAnything"}]}"#,
        )
        .unwrap();
        Self { dir }
    }

    pub fn config(&self) -> PullConfig {
        PullConfig {
            policy_path: Some(self.dir.path().join("policy.json")),
            registries_d: Some(self.dir.path().join("registries.d")),
            ..PullConfig::default()
        }
    }

    /// Attachments are written and read for the registry `host`; its
    /// repository `repo` needs the signature of the key.
    pub fn allow(&self, host: &str, repo: &str) {
        self.allow_writing(host, repo, None);
    }

    /// [`allow`](Self::allow), the signatures written as `mode`
    /// (`sigstore-attachments-write`).
    fn allow_writing(&self, host: &str, repo: &str, mode: Option<&str>) {
        let write = mode.map_or(String::new(), |m| {
            format!("    sigstore-attachments-write: {m}\n")
        });
        std::fs::write(
            self.dir.path().join("registries.d/e.yaml"),
            format!("docker:\n  {host}:\n    use-sigstore-attachments: true\n{write}"),
        )
        .unwrap();
        let key = self.dir.path().join("key.pub");
        std::fs::write(
            self.dir.path().join("policy.json"),
            serde_json::json!({
                "default": [{"type": "insecureAcceptAnything"}],
                "transports": {"docker": {
                    format!("{host}/{repo}"): [{"type": "sigstoreSigned", "keyPath": key}],
                }},
            })
            .to_string(),
        )
        .unwrap();
    }
}

fn tag_of(digest: &str) -> String {
    format!("manifest:{}.sig", digest.replacen(':', "-", 1))
}

/// The layers of the attachment manifest of `digest` in `reg`.
fn attachments(reg: &Registry, digest: &Digest) -> Option<OciManifest> {
    let body = reg
        .blobs
        .lock()
        .unwrap()
        .get(&tag_of(&digest.to_string()))?
        .clone();
    Some(serde_json::from_slice(&body).unwrap())
}

/// An engine with the policy of `dirs` that reads the registry `host` (its
/// fetcher has the registry configuration of the engine).
async fn reader_of(dirs: &Dirs, host: &str) -> Env {
    let client = client_for(&[host]);
    let reader = env_built(
        velarx_db::Database::open_in_memory().await.unwrap(),
        dirs.config(),
        Default::default(),
        Fetchers::default(),
        None,
        move |s| s.with_resolver(client),
    )
    .await;
    // (it pulls from `host`, through its fetcher)
    reader.trust(&[host]);
    reader
}

async fn pulled(host: &str, dirs: &Dirs, reference: &str) -> Result<(), velarx_types::ImageError> {
    let reader = reader_of(dirs, host).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let result = reader
        .service
        .pull_with_client(&client_for(&[host]), reference, tx)
        .await;
    result.map(|_| ())
}

async fn source(dirs: &Dirs) -> Env {
    source_trusting(dirs, &[]).await
}

/// [`source`], its fetcher knowing the registries `hosts` too.
async fn source_trusting(dirs: &Dirs, hosts: &[&str]) -> Env {
    let a = env_with(dirs.config()).await;
    a.trust(hosts);
    a.publish(
        &[&build_gzip(&[Item::File {
            name: "etc/hello",
            data: b"hello\n".to_vec(),
            chunk: 4096,
        }])],
        &[GZIP],
    );
    a.pull().await.unwrap();
    a
}

/// A pull the policy refuses records nothing of the image, not even the
/// index it went through; one it accepts records the index.
#[tokio::test]
async fn test_a_pull_the_policy_refuses_records_no_index() {
    let dirs = Dirs::new();
    let e = env_with(dirs.config()).await;
    let layer = build_gzip(&[Item::File {
        name: "etc/hello",
        data: b"hello\n".to_vec(),
        chunk: 4096,
    }]);
    let arch = velarx_registry::target::host_arch();
    let digest = publish_arch(&e.reg, &[&layer], &[GZIP], arch, "*");
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": digest, "size": 1,
            "platform": {"architecture": arch, "os": "linux"},
        }],
    })
    .to_string()
    .into_bytes();
    let index_digest = Digest::of(Algorithm::Sha256, &index);
    e.reg
        .blobs
        .lock()
        .unwrap()
        .insert("manifest:latest".into(), index);
    // (no signature of the key: refused)
    dirs.allow(&e.host, "test");
    assert!(e.pull().await.is_err());
    assert_eq!(e.db.index(&index_digest).await.unwrap(), None);
    std::fs::write(
        dirs.dir.path().join("policy.json"),
        r#"{"default":[{"type":"insecureAcceptAnything"}]}"#,
    )
    .unwrap();
    e.pull().await.unwrap();
    assert!(e.db.index(&index_digest).await.unwrap().is_some());
}

#[tokio::test]
async fn test_a_signed_push_is_pulled_under_a_sigstore_policy() {
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    dirs.allow(&a.host, "copy");
    let pushed = a
        .service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:v1", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();

    // The attachment: one layer, the payload of the signature, which says
    // the digest and the name of the push
    let manifest = attachments(&a.reg, &pushed.digest).expect("a sigstore attachment");
    assert_eq!(manifest.layers.len(), 1);
    let layer = &manifest.layers[0];
    assert_eq!(layer.media_type, sigstore::SIGSTORE_MEDIA_TYPE);
    let payload = a
        .reg
        .blobs
        .lock()
        .unwrap()
        .get(&layer.digest.to_string())
        .cloned()
        .unwrap();
    let signature = sigstore::Sigstore {
        mime_type: layer.media_type.clone(),
        payload,
        annotations: layer.annotations.clone().into_iter().collect(),
    };
    let root = TrustRoot {
        public_keys: vec![sigstore::public_key_from_pem(PUBLIC.as_bytes()).unwrap()],
        ..Default::default()
    };
    let verified = root.verify(&signature, 0).unwrap();
    assert_eq!(verified.manifest_digest, pushed.digest.to_string());
    assert_eq!(verified.docker_reference, format!("{}/copy:v1", a.host));
    assert!(sigstore::manifest_matches(
        &a.reg.blobs.lock().unwrap()[&format!("manifest:{}", pushed.digest)],
        &verified.manifest_digest
    ));

    pulled(&a.host, &dirs, &format!("{}/copy:v1", a.host))
        .await
        .unwrap();

    let other = a
        .service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:v2", a.host)),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(other.digest, pushed.digest);
    let e = pulled(&a.host, &dirs, &format!("{}/copy:v2", a.host))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("Source image rejected"), "{e}");

    // An edited manifest is another manifest: no signature covers it
    let mut edited: serde_json::Value = serde_json::from_slice(
        &a.reg.blobs.lock().unwrap()[&format!("manifest:{}", pushed.digest)],
    )
    .unwrap();
    edited["annotations"] = serde_json::json!({"edited": "yes"});
    let edited = serde_json::to_vec(&edited).unwrap();
    {
        let mut blobs = a.reg.blobs.lock().unwrap();
        blobs.insert("manifest:v1".into(), edited.clone());
        blobs.insert(format!("manifest:{}", sha(&edited)), edited);
    }
    let e = pulled(&a.host, &dirs, &format!("{}/copy:v1", a.host))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("Source image rejected"), "{e}");

    let again = a
        .service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:v3", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(again.digest, pushed.digest);
    assert_eq!(attachments(&a.reg, &pushed.digest).unwrap().layers.len(), 2);
}

/// What a cosign tag signature becomes as a referrer: the manifest of the
/// artifact is in the registry (not listed).
fn make_referrer(
    reg: &Registry,
    subject: &Digest,
    layer: &velarx_types::OciDescriptor,
) -> (String, Vec<u8>) {
    use velarx_signature::referrers::{artifact_for, Layer, Subject, MANIFEST_MEDIA_TYPE};
    let size = reg.blobs.lock().unwrap()[&format!("manifest:{subject}")].len();
    let (bytes, digest) = artifact_for(
        &Subject {
            media_type: MANIFEST_MEDIA_TYPE.into(),
            digest: subject.to_string(),
            size: size as u64,
        },
        &Layer {
            media_type: layer.media_type.clone(),
            digest: layer.digest.to_string(),
            size: layer.size as u64,
            annotations: layer.annotations.clone().into_iter().collect(),
        },
    )
    .unwrap();
    reg.blobs
        .lock()
        .unwrap()
        .insert(format!("manifest:{digest}"), bytes.clone());
    (digest, bytes)
}

/// An image whose only signature is an OCI referrer is accepted by a
/// sigstoreSigned policy, whether the registry serves the referrers endpoint
/// or has only the tag schema index; with no signature, or with
/// use-sigstore-attachments unset, it is refused.
#[tokio::test]
async fn test_a_signature_that_is_only_a_referrer_is_accepted_by_the_policy() {
    use std::sync::atomic::Ordering::SeqCst;
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    dirs.allow(&a.host, "copy");
    let pushed = a
        .service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:v1", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    let layer = attachments(&a.reg, &pushed.digest).unwrap().layers[0].clone();
    // (the signature moves from the cosign tag to a referrer)
    let sig_tag = tag_of(&pushed.digest.to_string());
    let sig_manifest = a.reg.blobs.lock().unwrap().remove(&sig_tag).unwrap();
    let name = format!("{}/copy:v1", a.host);
    let e = pulled(&a.host, &dirs, &name).await.unwrap_err().to_string();
    assert!(e.contains("Source image rejected"), "{e}");

    let (digest, bytes) = make_referrer(&a.reg, &pushed.digest, &layer);
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": digest,
            "size": bytes.len(),
            "artifactType": "application/vnd.dev.cosign.artifact.sig.v1+json",
        }],
    })
    .to_string();
    // the tag schema: the index is tagged with the digest
    let tag_schema = format!("manifest:sha256-{}", pushed.digest.hex());
    a.reg
        .blobs
        .lock()
        .unwrap()
        .insert(tag_schema.clone(), index.into_bytes());
    pulled(&a.host, &dirs, &name).await.unwrap();

    // the endpoint: the registry lists it
    a.reg.blobs.lock().unwrap().remove(&tag_schema);
    let e = pulled(&a.host, &dirs, &name).await.unwrap_err().to_string();
    assert!(e.contains("Source image rejected"), "{e}");
    a.reg.referrers_api.store(REFERRERS_SERVED, SeqCst);
    pulled(&a.host, &dirs, &name).await.unwrap();

    // the listing fails: the referrer is not found and that is no error of
    // its own, the cosign tag still gives the signature
    a.reg.referrers_api.store(REFERRERS_BROKEN, SeqCst);
    let e = pulled(&a.host, &dirs, &name).await.unwrap_err().to_string();
    assert!(e.contains("Source image rejected"), "{e}");
    a.reg.blobs.lock().unwrap().insert(sig_tag, sig_manifest);
    pulled(&a.host, &dirs, &name).await.unwrap();

    // without use-sigstore-attachments nothing is looked for
    a.reg.referrers_api.store(REFERRERS_SERVED, SeqCst);
    a.reg
        .blobs
        .lock()
        .unwrap()
        .remove(&tag_of(&pushed.digest.to_string()));
    let before = a.reg.logged("GET-REFERRERS");
    std::fs::write(dirs.dir.path().join("registries.d/e.yaml"), "docker: {}\n").unwrap();
    let e = pulled(&a.host, &dirs, &name).await.unwrap_err().to_string();
    assert!(e.contains("Source image rejected"), "{e}");
    assert_eq!(a.reg.logged("GET-REFERRERS"), before);
}

/// The manifests of `reg` whose subject is `digest`, by their digests.
fn referrers_of(reg: &Registry, digest: &Digest) -> Vec<(String, serde_json::Value)> {
    let blobs = reg.blobs.lock().unwrap();
    let mut found: std::collections::BTreeMap<String, serde_json::Value> = Default::default();
    for (key, body) in blobs.iter() {
        let Some(own) = key.strip_prefix("manifest:sha256:") else {
            continue;
        };
        let Ok(m) = serde_json::from_slice::<serde_json::Value>(body) else {
            continue;
        };
        if m["subject"]["digest"] == digest.to_string().as_str() {
            found.insert(format!("sha256:{own}"), m);
        }
    }
    found.into_iter().collect()
}

/// The index tagged with the digest (the referrers tag schema), if any.
fn tag_schema_of(reg: &Registry, digest: &Digest) -> Option<serde_json::Value> {
    let body = reg
        .blobs
        .lock()
        .unwrap()
        .get(&format!("manifest:sha256-{}", digest.hex()))?
        .clone();
    Some(serde_json::from_slice(&body).unwrap())
}

async fn signed_push(
    a: &Env,
    dirs: &Dirs,
    mode: Option<&str>,
    tag: &str,
) -> velarx_core::services::PushResult {
    dirs.allow_writing(&a.host, "copy", mode);
    a.service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:{tag}", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap()
}

/// `sigstore-attachments-write: referrers` writes the signature as an
/// artifact manifest of the signed manifest, not as the cosign tag: on a
/// registry with no endpoint the index tagged with the digest lists it, on
/// one that serves the endpoint and says it indexed the manifest nothing is
/// tagged, one that serves the endpoint without saying so gets the tag
/// too, and one whose listing fails but which says it indexed the manifest
/// gets none (the header alone decides).  A pull under the policy accepts the
/// image where the listing works.
#[tokio::test]
async fn test_a_signature_is_written_as_a_referrer() {
    use std::sync::atomic::Ordering::SeqCst;
    for (api, tag_schema, readable) in [
        (REFERRERS_NONE, true, true),
        (REFERRERS_SERVED, false, true),
        (REFERRERS_NO_SUBJECT_HEADER, true, true),
        (REFERRERS_BROKEN, false, false),
    ] {
        let dirs = Dirs::new();
        let a = source(&dirs).await;
        a.reg.referrers_api.store(api, SeqCst);
        let pushed = signed_push(&a, &dirs, Some("referrers"), "v1").await;
        assert!(
            attachments(&a.reg, &pushed.digest).is_none(),
            "{api}: no cosign tag"
        );
        let referrers = referrers_of(&a.reg, &pushed.digest);
        assert_eq!(referrers.len(), 1, "{api}");
        let (digest, manifest) = &referrers[0];
        assert_eq!(
            manifest["artifactType"],
            "application/vnd.dev.cosign.artifact.sig.v1+json"
        );
        assert_eq!(
            manifest["config"]["mediaType"],
            "application/vnd.oci.empty.v1+json"
        );
        // (the empty configuration is in the registry: it is the blob the
        // manifest names, and the registry refuses a manifest without it)
        assert!(a
            .reg
            .blobs
            .lock()
            .unwrap()
            .contains_key(velarx_signature::referrers::EMPTY_DIGEST));
        assert_eq!(manifest["subject"]["size"], pushed.size);
        assert_eq!(manifest["subject"]["mediaType"], pushed.media_type);
        assert_eq!(manifest["layers"].as_array().unwrap().len(), 1);
        assert_eq!(
            manifest["layers"][0]["mediaType"],
            sigstore::SIGSTORE_MEDIA_TYPE
        );
        let index = tag_schema_of(&a.reg, &pushed.digest);
        assert_eq!(index.is_some(), tag_schema, "{api}: the tag schema index");
        if let Some(index) = index {
            assert_eq!(index["manifests"].as_array().unwrap().len(), 1);
            assert_eq!(index["manifests"][0]["digest"], digest.as_str());
        }
        if readable {
            pulled(&a.host, &dirs, &format!("{}/copy:v1", a.host))
                .await
                .unwrap();
        }

        // another signature of the same manifest is another referrer, and
        // the index lists both
        signed_push(&a, &dirs, Some("referrers"), "v2").await;
        assert_eq!(referrers_of(&a.reg, &pushed.digest).len(), 2, "{api}");
        if tag_schema {
            let index = tag_schema_of(&a.reg, &pushed.digest).unwrap();
            assert_eq!(index["manifests"].as_array().unwrap().len(), 2, "{api}");
        }
    }
}

/// What Velarx wrote in the index tagged with the digest is read even when
/// the referrers endpoint of the registry (or the proxy before it) answers
/// with a failure: the signatures are verified anyway.
#[tokio::test]
async fn test_a_failing_referrers_endpoint_does_not_hide_the_tag_schema_index() {
    use std::sync::atomic::Ordering::SeqCst;
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    a.reg.referrers_api.store(REFERRERS_NONE, SeqCst);
    let pushed = signed_push(&a, &dirs, Some("referrers"), "v1").await;
    assert!(tag_schema_of(&a.reg, &pushed.digest).is_some());
    a.reg.referrers_api.store(REFERRERS_BROKEN, SeqCst);
    let before = a.reg.logged("GET-REFERRERS");
    pulled(&a.host, &dirs, &format!("{}/copy:v1", a.host))
        .await
        .unwrap();
    assert!(a.reg.logged("GET-REFERRERS") > before);
}

/// A destination that names a digest is asked for the referrers of the
/// manifest as `NAME@DIGEST`, not `NAME@DIGEST@DIGEST` (which no registry
/// can be asked): the listing of the registry is read before the signature
/// is written.
#[tokio::test]
async fn test_a_destination_with_a_digest_is_asked_for_its_referrers() {
    use std::sync::atomic::Ordering::SeqCst;
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    a.reg.referrers_api.store(REFERRERS_SERVED, SeqCst);
    dirs.allow_writing(&a.host, "copy", Some("referrers"));
    let image = a
        .service
        .get(&format!("{}/test:latest", a.host))
        .await
        .unwrap();
    let before = a.reg.logged("GET-REFERRERS");
    let pushed = a
        .service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy@{}", a.host, image.manifest_digest)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(referrers_of(&a.reg, &pushed.digest).len(), 1);
    assert_eq!(a.reg.logged("GET-REFERRERS"), before + 1);
}

/// `both` writes the cosign tag and a referrer, the default only the tag.
#[tokio::test]
async fn test_the_write_mode_chooses_the_layout() {
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    let default = signed_push(&a, &dirs, None, "v1").await;
    assert!(attachments(&a.reg, &default.digest).is_some());
    assert!(referrers_of(&a.reg, &default.digest).is_empty());
    assert!(tag_schema_of(&a.reg, &default.digest).is_none());

    let dirs = Dirs::new();
    let a = source(&dirs).await;
    let both = signed_push(&a, &dirs, Some("both"), "v1").await;
    assert_eq!(attachments(&a.reg, &both.digest).unwrap().layers.len(), 1);
    assert_eq!(referrers_of(&a.reg, &both.digest).len(), 1);
    pulled(&a.host, &dirs, &format!("{}/copy:v1", a.host))
        .await
        .unwrap();
}

/// A list of sha512 digests is refused before anything is pushed where
/// its signature would be a cosign tag, and signed where it is a referrer.
#[tokio::test]
async fn test_a_sha512_list_is_refused_before_anything_is_pushed() {
    for (mode, refused) in [
        (None, true),
        (Some("both"), true),
        (Some("referrers"), false),
    ] {
        let dirs = Dirs::new();
        let a = source(&dirs).await;
        dirs.allow_writing(&a.host, "listed", mode);
        let svc = &a.service;
        let image = svc.get(&format!("{}/test:latest", a.host)).await.unwrap();
        svc.manifest_create(
            "big",
            &[format!("containers-storage:{}", image.id)],
            &AddOptions::default(),
            &Default::default(),
            false,
            Some("sha512"),
        )
        .await
        .unwrap();
        let before = a.reg.logged("PUT");
        let pushed = svc
            .manifest_push(
                "big",
                &format!("{}/listed:v1", a.host),
                &ListPushOptions {
                    tls_verify: false,
                    sign: Some(signer()),
                    ..ListPushOptions::default()
                },
            )
            .await;
        if refused {
            let e = pushed.unwrap_err().to_string();
            assert!(e.contains("sha512 manifest digest"), "{mode:?}: {e}");
            assert_eq!(a.reg.logged("PUT"), before, "{mode:?}: nothing is pushed");
        } else {
            pushed.unwrap();
        }
    }
}

/// Signing the manifest of a list that was just pushed reads nothing of the
/// registry for its descriptor (its media type and size), in either layout.
#[tokio::test]
async fn test_the_manifest_to_sign_is_not_read_from_the_registry() {
    for mode in [None, Some("referrers")] {
        let dirs = Dirs::new();
        let a = source(&dirs).await;
        dirs.allow_writing(&a.host, "listed", mode);
        let svc = &a.service;
        let image = svc.get(&format!("{}/test:latest", a.host)).await.unwrap();
        svc.manifest_create(
            "mlist",
            &[format!("containers-storage:{}", image.id)],
            &AddOptions::default(),
            &Default::default(),
            false,
            None,
        )
        .await
        .unwrap();
        let digest = svc
            .manifest_push(
                "mlist",
                &format!("{}/listed:v1", a.host),
                &ListPushOptions {
                    tls_verify: false,
                    sign: Some(signer()),
                    ..ListPushOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            a.reg.logged(&format!("GET-MANIFEST {digest}")),
            0,
            "{mode:?}"
        );
        if mode.is_some() {
            let referrers = referrers_of(&a.reg, &digest);
            assert_eq!(referrers.len(), 1);
            let list = a.reg.blobs.lock().unwrap()[&format!("manifest:{digest}")].len();
            assert_eq!(referrers[0].1["subject"]["size"], list);
            assert_eq!(
                referrers[0].1["subject"]["mediaType"],
                "application/vnd.oci.image.index.v1+json"
            );
        }
    }
}

/// A list whose entries have no media type and no size is signed with the
/// cosign tag, the instance and the list, as it was: only a signature that is
/// a referrer needs the descriptor of what it signs, and the instances
/// pushed from the store have the one of what is pushed anyway.
#[tokio::test]
async fn test_a_list_whose_entries_have_no_descriptor_is_signed_with_the_tag() {
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    dirs.allow(&a.host, "listed");
    let svc = &a.service;
    let image = svc.get(&format!("{}/test:latest", a.host)).await.unwrap();
    svc.manifest_create(
        "mlist",
        &[format!("containers-storage:{}", image.id)],
        &AddOptions::default(),
        &Default::default(),
        false,
        None,
    )
    .await
    .unwrap();
    // (the entries as a list made by another tool may have them)
    let record =
        a.db.list_manifest_lists()
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
    let mut index: serde_json::Value = serde_json::from_str(&record.manifest).unwrap();
    for entry in index["manifests"].as_array_mut().unwrap() {
        entry.as_object_mut().unwrap().remove("mediaType");
        entry.as_object_mut().unwrap().remove("size");
    }
    assert!(a
        .db
        .swap_manifest_list(&record.id, &record.manifest, &index.to_string())
        .await
        .unwrap());
    let digest = svc
        .manifest_push(
            "mlist",
            &format!("{}/listed:v1", a.host),
            &ListPushOptions {
                tls_verify: false,
                sign: Some(signer()),
                ..ListPushOptions::default()
            },
        )
        .await
        .unwrap();
    assert!(attachments(&a.reg, &digest).is_some());
    assert!(attachments(&a.reg, &image.manifest_digest).is_some());
}

/// The subject of the signature of an instance that is an artifact is the
/// descriptor of the manifest that was pushed, not what the entry of the
/// list says of it (a stored size can be wrong, or missing).
#[tokio::test]
async fn test_the_subject_of_an_artifacts_signature_is_what_was_pushed() {
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    dirs.allow_writing(&a.host, "listed", Some("referrers"));
    let svc = &a.service;
    svc.manifest_create(
        "arts",
        &[],
        &AddOptions::default(),
        &Default::default(),
        false,
        None,
    )
    .await
    .unwrap();
    let file = a._tmp.path().join("payload.txt");
    std::fs::write(&file, b"an artifact\n").unwrap();
    svc.manifest_add_artifact(
        "arts",
        &[("payload.txt".to_string(), file)],
        &velarx_core::services::ArtifactOptions::default(),
        &velarx_core::services::InstanceOptions::default(),
        false,
        &velarx_registry::auth::RegistryAccess::default(),
    )
    .await
    .unwrap();
    let record =
        a.db.list_manifest_lists()
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
    let mut index: serde_json::Value = serde_json::from_str(&record.manifest).unwrap();
    let entry = &mut index["manifests"][0];
    let instance: Digest = entry["digest"].as_str().unwrap().parse().unwrap();
    entry["size"] = serde_json::json!(1);
    entry.as_object_mut().unwrap().remove("mediaType");
    assert!(a
        .db
        .swap_manifest_list(&record.id, &record.manifest, &index.to_string())
        .await
        .unwrap());
    svc.manifest_push(
        "arts",
        &format!("{}/listed:v1", a.host),
        &ListPushOptions {
            tls_verify: false,
            sign: Some(signer()),
            ..ListPushOptions::default()
        },
    )
    .await
    .unwrap();
    let pushed = a.reg.blobs.lock().unwrap()[&format!("manifest:{instance}")].len();
    let referrers = referrers_of(&a.reg, &instance);
    assert_eq!(referrers.len(), 1);
    assert_eq!(referrers[0].1["subject"]["size"], pushed);
    assert_eq!(
        referrers[0].1["subject"]["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );
}

/// [`source`], its fetcher reading the registry through a mirror too: the
/// mirror, and its registry.
async fn source_mirrored(dirs: &Dirs) -> (Env, Arc<Registry>) {
    let (mirror, mirror_reg) = start_registry().await;
    let a = env_with(dirs.config()).await;
    a.mirror(&mirror);
    a.publish(
        &[&build_gzip(&[Item::File {
            name: "etc/hello",
            data: b"hello\n".to_vec(),
            chunk: 4096,
        }])],
        &[GZIP],
    );
    a.pull().await.unwrap();
    (a, mirror_reg)
}

/// What a push reads to extend the tag schema index is the index of the
/// destination, not the one of a stale mirror of it: the mirror's would be
/// merged and put back, and the signatures of the destination dropped.
#[tokio::test]
async fn test_the_index_a_push_extends_is_the_destinations_not_a_mirrors() {
    let dirs = Dirs::new();
    let (a, mirror) = source_mirrored(&dirs).await;
    let first = signed_push(&a, &dirs, Some("referrers"), "v1").await;
    let index = tag_schema_of(&a.reg, &first.digest).unwrap();
    assert_eq!(index["manifests"].as_array().unwrap().len(), 1);
    let kept = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .to_string();
    // the mirror has an older index of the same tag
    let stale = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{}", "ab".repeat(32)),
            "size": 1,
            "artifactType": "application/vnd.dev.cosign.artifact.sig.v1+json",
        }],
    });
    mirror.blobs.lock().unwrap().insert(
        format!("manifest:sha256-{}", first.digest.hex()),
        stale.to_string().into_bytes(),
    );
    signed_push(&a, &dirs, Some("referrers"), "v2").await;
    let index = tag_schema_of(&a.reg, &first.digest).unwrap();
    let listed: Vec<&str> = index["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["digest"].as_str().unwrap())
        .collect();
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert!(listed.contains(&kept.as_str()), "{listed:?}");
    assert!(!listed.iter().any(|d| d.contains(&"ab".repeat(32))));
}

/// The same for the cosign tag: the layers a push adds its signature to are
/// those of the destination's manifest, not a mirror's.
#[tokio::test]
async fn test_the_cosign_tag_a_push_extends_is_the_destinations_not_a_mirrors() {
    let dirs = Dirs::new();
    let (a, mirror) = source_mirrored(&dirs).await;
    let first = signed_push(&a, &dirs, None, "v1").await;
    let kept = attachments(&a.reg, &first.digest).unwrap().layers[0]
        .digest
        .to_string();
    let stale = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{}", "cd".repeat(32)),
            "size": 2,
        },
        "layers": [{
            "mediaType": sigstore::SIGSTORE_MEDIA_TYPE,
            "digest": format!("sha256:{}", "ab".repeat(32)),
            "size": 1,
        }],
    });
    mirror.blobs.lock().unwrap().insert(
        tag_of(&first.digest.to_string()),
        stale.to_string().into_bytes(),
    );
    signed_push(&a, &dirs, None, "v2").await;
    let layers: Vec<String> = attachments(&a.reg, &first.digest)
        .unwrap()
        .layers
        .iter()
        .map(|l| l.digest.to_string())
        .collect();
    assert_eq!(layers.len(), 2, "{layers:?}");
    assert!(layers.contains(&kept), "{layers:?}");
    assert!(!layers.iter().any(|d| d.contains(&"ab".repeat(32))));
}

/// A pull by digest through the fetcher, which has `mirror` as a mirror for
/// digests only.
async fn pulled_through_digest_mirror(
    host: &str,
    mirror: &str,
    dirs: &Dirs,
    reference: &str,
) -> Result<(), velarx_types::ImageError> {
    let reader = reader_of(dirs, host).await;
    reader.mirror_for_digests(mirror);
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    reader
        .service
        .pull_with_client(&client_for(&[host]), reference, tx)
        .await
        .map(|_| ())
}

/// A mirror for digests only is asked for the manifest of the image by its
/// digest, not for the tags of its signatures: a stale copy of the cosign
/// tag (or of the tag of the referrers) there must not hide what the
/// registry has, which is what a pull by digest under a sigstoreSigned
/// policy needs.
#[tokio::test]
async fn test_a_mirror_for_digests_does_not_hide_the_signatures_of_the_registry() {
    for mode in [None, Some("referrers")] {
        let dirs = Dirs::new();
        let a = source(&dirs).await;
        let pushed = signed_push(&a, &dirs, mode, "v1").await;
        let (mirror, mirror_reg) = start_registry().await;
        // (the stale copy: the tag is there, with nothing that is a signature)
        let stale = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [],
            "layers": [],
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{}", "cd".repeat(32)),
                "size": 2,
            },
        });
        mirror_reg.blobs.lock().unwrap().insert(
            // (the cosign tag, or the tag of the referrers)
            match mode {
                None => tag_of(&pushed.digest.to_string()),
                Some(_) => format!("manifest:sha256-{}", pushed.digest.hex()),
            },
            stale.to_string().into_bytes(),
        );
        let name = format!("{}/copy@{}", a.host, pushed.digest);
        pulled_through_digest_mirror(&a.host, &mirror, &dirs, &name)
            .await
            .unwrap_or_else(|e| panic!("{mode:?}: {e}"));
        assert!(mirror_reg.logged("GET-MANIFEST sha256-") == 0, "{mode:?}");
    }
}

/// The tag of the tag schema is not overwritten when it is not an index.
#[tokio::test]
async fn test_a_tag_that_is_not_an_index_is_not_overwritten() {
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    dirs.allow_writing(&a.host, "copy", Some("referrers"));
    let first = signed_push(&a, &dirs, Some("referrers"), "v1").await;
    let tag = format!("manifest:sha256-{}", first.digest.hex());
    let junk = br#"{"schemaVersion":2,"layers":[]}"#.to_vec();
    a.reg
        .blobs
        .lock()
        .unwrap()
        .insert(tag.clone(), junk.clone());
    let e = a
        .service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:v2", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("not an OCI index"), "{e}");
    assert_eq!(a.reg.blobs.lock().unwrap()[&tag], junk);
}

#[tokio::test]
async fn test_a_signed_push_without_a_place_for_the_signature_fails_first() {
    let dirs = Dirs::new();
    // registries.d says nothing of the registry
    let (host_b, b) = start_registry().await;
    let a = source_trusting(&dirs, &[&host_b]).await;
    let e = a
        .service
        .push_with_client(
            &client_for(&[&a.host, &host_b]),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{host_b}/copy:v1")),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("no applicable signature storage"), "{e}");
    assert_eq!(b.logged("PUT-MANIFEST"), 0);
    assert_eq!(b.logged("PATCH"), 0);
}

#[tokio::test]
async fn test_a_signature_goes_to_the_staging_storage_of_the_signature_files() {
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    let store = tempfile::tempdir().unwrap();
    std::fs::write(
        dirs.dir.path().join("registries.d/e.yaml"),
        format!(
            "docker:\n  {}:\n    lookaside-staging: file://{}\n",
            a.host,
            store.path().display()
        ),
    )
    .unwrap();
    let pushed = a
        .service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:v1", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    assert!(attachments(&a.reg, &pushed.digest).is_none());
    let file = store.path().join(format!(
        "copy@{}/signature-1",
        pushed.digest.to_string().replacen(':', "=", 1)
    ));
    let blob = std::fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let velarx_signature::sigstore::Signature::Sigstore(s) =
        velarx_signature::sigstore::Signature::from_blob(&blob).unwrap()
    else {
        panic!("not a sigstore signature");
    };
    let root = TrustRoot {
        public_keys: vec![sigstore::public_key_from_pem(PUBLIC.as_bytes()).unwrap()],
        ..Default::default()
    };
    assert_eq!(
        root.verify(&s, 0).unwrap().manifest_digest,
        pushed.digest.to_string()
    );
}

/// An http server of the files of `dir` (a lookaside storage): its
/// address and the requests it was asked.
async fn serve_files(dir: &std::path::Path) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (root, count) = (dir.to_path_buf(), asked.clone());
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let (root, count) = (root.clone(), count.clone());
        async move {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let rel = uri.path().trim_start_matches('/').to_string();
            match std::fs::read(root.join(rel)) {
                Ok(body) => (axum::http::StatusCode::OK, body),
                Err(_) => (axum::http::StatusCode::NOT_FOUND, Vec::new()),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr.to_string(), asked)
}

/// A signature in a lookaside storage over http is read by the registry
/// fetcher (the engine opens no connection for it) and satisfies the
/// policy; with none there, the pull is refused.
#[tokio::test]
async fn test_a_signature_of_a_lookaside_storage_over_http_is_read_by_the_fetcher() {
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    let store = tempfile::tempdir().unwrap();
    let conf = dirs.dir.path().join("registries.d/e.yaml");
    std::fs::write(
        &conf,
        format!(
            "docker:\n  {}:\n    lookaside-staging: file://{}\n",
            a.host,
            store.path().display()
        ),
    )
    .unwrap();
    let pushed = a
        .service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:v1", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    assert!(attachments(&a.reg, &pushed.digest).is_none());
    // the readers: the policy needs the key's signature, found over http
    dirs.allow(&a.host, "copy");
    let (server, asked) = serve_files(store.path()).await;
    std::fs::write(
        &conf,
        format!("docker:\n  {}:\n    lookaside: http://{server}\n", a.host),
    )
    .unwrap();
    let name = format!("{}/copy:v1", a.host);
    pulled(&a.host, &dirs, &name).await.unwrap();
    assert!(
        asked.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "signature-1 and the end"
    );
    // nothing there: refused
    std::fs::remove_dir_all(
        store
            .path()
            .join("copy@".to_string() + &pushed.digest.to_string().replacen(':', "=", 1)),
    )
    .unwrap();
    let e = pulled(&a.host, &dirs, &name).await.unwrap_err().to_string();
    assert!(e.contains("signature"), "{e}");
}

#[tokio::test]
async fn test_a_list_push_signs_the_instances_and_the_list_with_the_name_of_the_list() {
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    dirs.allow(&a.host, "listed");
    let svc = &a.service;
    let image = svc.get(&format!("{}/test:latest", a.host)).await.unwrap();
    svc.manifest_create(
        "mlist",
        &[format!("containers-storage:{}", image.id)],
        &AddOptions::default(),
        &Default::default(),
        false,
        None,
    )
    .await
    .unwrap();
    let digest = svc
        .manifest_push(
            "mlist",
            &format!("{}/listed:v1", a.host),
            &ListPushOptions {
                tls_verify: false,
                sign: Some(signer()),
                ..ListPushOptions::default()
            },
        )
        .await
        .unwrap();
    let root = TrustRoot {
        public_keys: vec![sigstore::public_key_from_pem(PUBLIC.as_bytes()).unwrap()],
        ..Default::default()
    };
    let list = svc.manifest_lookup("mlist").await.unwrap().unwrap();
    let mut signed = vec![digest];
    signed.extend(
        list.instances()
            .iter()
            .filter_map(|i| i["digest"].as_str().map(|d| d.parse::<Digest>().unwrap())),
    );
    assert_eq!(signed.len(), 2);
    for d in &signed {
        let manifest = attachments(&a.reg, d).unwrap_or_else(|| panic!("no signature of {d}"));
        let layer = &manifest.layers[0];
        let signature = sigstore::Sigstore {
            mime_type: layer.media_type.clone(),
            payload: a
                .reg
                .blobs
                .lock()
                .unwrap()
                .get(&layer.digest.to_string())
                .cloned()
                .unwrap(),
            annotations: layer.annotations.clone().into_iter().collect(),
        };
        let v = root.verify(&signature, 0).unwrap();
        assert_eq!(v.manifest_digest, d.to_string());
        // (the instances are signed with the name of the list)
        assert_eq!(v.docker_reference, format!("{}/listed:v1", a.host));
    }
}

/// The requests of the signature (the attachment's manifest read, its
/// blobs and manifest put) go through the confined workers like those of
/// the push, which connect: the daemon connects to nothing itself.
#[tokio::test]
async fn test_a_signed_push_through_confined_workers() {
    let dirs = Dirs::new();
    let a = env_with(PullConfig {
        worker_path: Some(registry_bin().into()),
        ..dirs.config()
    })
    .await;
    let (host_b, b) = start_registry().await;
    a.trust(&[&host_b]);
    a.publish(
        &[&build_gzip(&[Item::File {
            name: "etc/hello",
            data: b"hello\n".to_vec(),
            chunk: 4096,
        }])],
        &[GZIP],
    );
    a.pull().await.unwrap();
    dirs.allow(&host_b, "copy");
    let pushed = a
        .service
        .push_with_client(
            &client_for(&[&a.host, &host_b]),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{host_b}/copy:v1")),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(attachments(&b, &pushed.digest).unwrap().layers.len(), 1);
    assert_eq!(b.mine.load(std::sync::atomic::Ordering::SeqCst), 0);
    // and the second signature finds the first one to add to
    a.service
        .push_with_client(
            &client_for(&[&a.host, &host_b]),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{host_b}/copy:v1")),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(attachments(&b, &pushed.digest).unwrap().layers.len(), 2);
}

/// The signatures a container's image must have: `require` wants a
/// requirement of the policy that a signature satisfied for every name of
/// the image, and an image with no name is refused; in every mode the names
/// an image was pulled by are names, judged as its tags.
#[tokio::test]
async fn test_a_required_signature_is_checked_for_every_name_of_the_image() {
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    dirs.allow(&a.host, "copy");
    a.service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:v1", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    let reader = reader_of(&dirs, &a.host).await;
    let name = format!("{}/copy:v1", a.host);
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    reader
        .service
        .pull_with_client(&client_for(&[&a.host]), &name, tx)
        .await
        .unwrap();
    let svc = &reader.service;
    let image = svc.get(&name).await.unwrap();
    let why: &'static str = "[containers] image_signature is \"require\"";
    // (the tags of now, as a create reads them with the image)
    let id = &image.id;
    let tags = move || async move { svc.get_tags(id).await.unwrap() };

    svc.verify_stored(&name, &image, &tags().await, SignatureJudging::Require(why))
        .await
        .unwrap();
    svc.verify_stored(&name, &image, &tags().await, SignatureJudging::Policy)
        .await
        .unwrap();

    // another name, which the policy accepts without a signature
    svc.tag(&image.id, "localhost/free:1").await.unwrap();
    let e = svc
        .verify_stored(&name, &image, &tags().await, SignatureJudging::Require(why))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("localhost/free:1")
            && e.contains("accepts it without a signature")
            && e.ends_with(why),
        "{e}"
    );
    svc.verify_stored(&name, &image, &tags().await, SignatureJudging::Policy)
        .await
        .unwrap();
    svc.untag(&image.id, &["localhost/free:1".to_string()])
        .await
        .unwrap();

    // no tag: the name it was pulled by is a name, judged with the
    // signature stored by the pull, under require as under check
    svc.untag(&image.id, std::slice::from_ref(&name))
        .await
        .unwrap();
    assert!(tags().await.is_empty());
    svc.verify_stored(
        &image.id,
        &image,
        &tags().await,
        SignatureJudging::Require(why),
    )
    .await
    .unwrap();
    svc.verify_stored(&image.id, &image, &tags().await, SignatureJudging::Check)
        .await
        .unwrap();
    // an image never pulled and without a tag has no name: refused under
    // check and require, as by podman's branch, with the same words; the
    // default of a create runs it
    let mut empty = tempfile::tempfile().unwrap();
    std::io::Write::write_all(&mut empty, &[0u8; 1024]).unwrap();
    let id = svc.import_tar(empty, None, &[], None).await.unwrap();
    let unnamed = svc.get(&id).await.unwrap();
    assert!(svc.get_tags(&id).await.unwrap().is_empty());
    let e = svc
        .verify_stored(&id, &unnamed, &[], SignatureJudging::Check)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains(&format!(
            "image {} has no name the signature policy can be applied to",
            &unnamed.config_digest.hex()[..12]
        )) && e.ends_with("signature=check judges an image by its names"),
        "{e}"
    );
    let e = svc
        .verify_stored(&id, &unnamed, &[], SignatureJudging::Require(why))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("has no name the signature policy can be applied to") && e.ends_with(why),
        "{e}"
    );
    svc.verify_stored(&id, &unnamed, &[], SignatureJudging::Policy)
        .await
        .unwrap();
    // without `require`, the name it was pulled by is judged: it passes
    // with the signature stored by the pull ...
    svc.verify_stored(&image.id, &image, &tags().await, SignatureJudging::Policy)
        .await
        .unwrap();
    // ... and not once the policy wants another key
    let other = openssl::ec::EcKey::generate(
        &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap(),
    )
    .unwrap();
    let other = openssl::pkey::PKey::from_ec_key(other).unwrap();
    std::fs::write(
        dirs.dir.path().join("other.pub"),
        other.public_key_to_pem().unwrap(),
    )
    .unwrap();
    let policy = std::fs::read_to_string(dirs.dir.path().join("policy.json")).unwrap();
    std::fs::write(
        dirs.dir.path().join("policy.json"),
        policy.replace("key.pub", "other.pub"),
    )
    .unwrap();
    let e = svc
        .verify_stored(&image.id, &image, &tags().await, SignatureJudging::Policy)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("Source image rejected"), "{e}");
    // ... under require too: the name it was pulled by is judged, as by
    // check
    let e = svc
        .verify_stored(
            &image.id,
            &image,
            &tags().await,
            SignatureJudging::Require(why),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("Source image rejected"), "{e}");
}

/// The policy of now judges the image at a start, as `signature=check`
/// asks: signature rules must be satisfied, `reject` refuses (a key removed
/// from the policy, a scope rejected after the container was made), an
/// image the policy accepts without a signature runs; `require` wants a
/// signature for every name; the default of a create applies the signature
/// rules, not `reject` (as podman, which runs the images of its store).
#[tokio::test]
async fn test_the_policy_of_now_is_judged_whole_for_check_and_require() {
    use SignatureJudging::{Check, Policy, Require};
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    dirs.allow(&a.host, "copy");
    a.service
        .push_with_client(
            &a.client(),
            &format!("{}/test:latest", a.host),
            &PushOptions {
                destination: Some(format!("{}/copy:v1", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();
    let reader = reader_of(&dirs, &a.host).await;
    let name = format!("{}/copy:v1", a.host);
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    reader
        .service
        .pull_with_client(&client_for(&[&a.host]), &name, tx)
        .await
        .unwrap();
    let svc = &reader.service;
    let image = svc.get(&name).await.unwrap();
    let tags = svc.get_tags(&image.id).await.unwrap();
    let why: &'static str = "--security-opt signature=require";
    let policy = |json: serde_json::Value| {
        std::fs::write(dirs.dir.path().join("policy.json"), json.to_string()).unwrap()
    };
    let judge = |j| svc.verify_stored(&name, &image, &tags, j);
    let scope = format!("{}/copy", a.host);
    let key = dirs.dir.path().join("key.pub");

    // the signature satisfies the rule
    for j in [Policy, Check, Require(why)] {
        judge(j).await.unwrap();
    }
    // the key is removed from the policy (another one asked): no signature
    // satisfies it
    let other = openssl::ec::EcKey::generate(
        &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dirs.dir.path().join("other.pub"),
        openssl::pkey::PKey::from_ec_key(other)
            .unwrap()
            .public_key_to_pem()
            .unwrap(),
    )
    .unwrap();
    policy(serde_json::json!({
        "default": [{"type": "insecureAcceptAnything"}],
        "transports": {"docker": {&scope: [{"type": "sigstoreSigned", "keyPath": dirs.dir.path().join("other.pub")}]}},
    }));
    for j in [Policy, Check, Require(why)] {
        let e = judge(j).await.unwrap_err().to_string();
        assert!(e.contains("Source image rejected"), "{j:?}: {e}");
    }
    // a scope that is rejected: check and require refuse, naming the scope,
    // also with a signature rule beside it; the default of a create does not
    for reqs in [
        serde_json::json!([{"type": "reject"}]),
        serde_json::json!([{"type": "sigstoreSigned", "keyPath": key}, {"type": "reject"}]),
        serde_json::json!([{"type": "insecureAcceptAnything"}, {"type": "reject"}]),
    ] {
        policy(serde_json::json!({
            "default": [{"type": "insecureAcceptAnything"}],
            "transports": {"docker": {&scope: reqs}},
        }));
        judge(Policy).await.unwrap();
        for j in [Check, Require(why)] {
            let e = judge(j).await.unwrap_err().to_string();
            assert!(
                e.contains("rejects it")
                    && e.contains(&format!("scope {scope}"))
                    && !e.contains("without a signature"),
                "{j:?}: {e}"
            );
        }
    }
    // the policy accepts it without a signature: it runs, unless a
    // signature is required
    policy(serde_json::json!({"default": [{"type": "insecureAcceptAnything"}]}));
    judge(Policy).await.unwrap();
    judge(Check).await.unwrap();
    let e = judge(Require(why)).await.unwrap_err().to_string();
    assert!(e.contains("accepts it without a signature"), "{e}");
    // and under a default that rejects, check and require refuse a name of
    // a registry, naming the default; the default of a create does not
    policy(serde_json::json!({"default": [{"type": "reject"}]}));
    judge(Policy).await.unwrap();
    for j in [Check, Require(why)] {
        let e = judge(j).await.unwrap_err().to_string();
        assert!(e.contains("rejects it (the default)"), "{j:?}: {e}");
    }
}

/// An image velarx made states the fs-verity digest of the EROFS image of
/// each layer on its descriptor: a signed push signs those bytes, so the
/// signature covers the digests, and a manifest whose layer annotation was
/// edited is another manifest that no signature covers.
#[tokio::test]
async fn test_a_signed_push_of_a_velarx_image_signs_the_layer_digests() {
    const KEY: &str = velarx_core::services::LAYER_EROFS_ANNOTATION;
    let dirs = Dirs::new();
    let a = source(&dirs).await;
    dirs.allow(&a.host, "built");
    let parent = a
        .service
        .get(&format!("{}/test:latest", a.host))
        .await
        .unwrap();
    let changes = tempfile::tempdir().unwrap();
    std::fs::create_dir(changes.path().join("app")).unwrap();
    std::fs::write(changes.path().join("app/new"), b"made by velarx\n").unwrap();
    let id = a
        .service
        .commit_dir(
            Some(&parent.id),
            Some(changes.path()),
            &velarx_core::services::CommitOptions {
                names: vec!["built:v1".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let pushed = a
        .service
        .push_with_client(
            &a.client(),
            &id,
            &PushOptions {
                destination: Some(format!("{}/built:v1", a.host)),
                sign: Some(signer()),
                ..PushOptions::default()
            },
        )
        .await
        .unwrap();

    // The manifest signed is the one velarx wrote, with the digests
    let body = a.reg.blobs.lock().unwrap()[&format!("manifest:{}", pushed.digest)].clone();
    assert_eq!(sha(&body), pushed.digest);
    let m: OciManifest = serde_json::from_slice(&body).unwrap();
    assert_eq!(m.layers.len(), 2);
    // (the layers of the image are what the push compressed: the EROFS
    // images are those of the layers of the store)
    let stored = a.db.get_image_layers(&id).await.unwrap();
    assert_eq!(stored.len(), m.layers.len());
    for (l, record) in m.layers.iter().zip(&stored) {
        assert_eq!(
            l.annotations[KEY],
            record.erofs.clone().unwrap(),
            "{}",
            l.digest
        );
    }
    let attachment = attachments(&a.reg, &pushed.digest).expect("a sigstore attachment");
    let layer = &attachment.layers[0];
    let signature = sigstore::Sigstore {
        mime_type: layer.media_type.clone(),
        payload: a.reg.blobs.lock().unwrap()[&layer.digest.to_string()].clone(),
        annotations: layer.annotations.clone().into_iter().collect(),
    };
    let root = TrustRoot {
        public_keys: vec![sigstore::public_key_from_pem(PUBLIC.as_bytes()).unwrap()],
        ..Default::default()
    };
    let verified = root.verify(&signature, 0).unwrap();
    assert_eq!(verified.manifest_digest, pushed.digest.to_string());
    assert!(sigstore::manifest_matches(&body, &verified.manifest_digest));
    pulled(&a.host, &dirs, &format!("{}/built:v1", a.host))
        .await
        .unwrap();

    // The same manifest with another digest in the annotation of a layer,
    // under the signed tag: the signature is not over it
    let mut edited: serde_json::Value = serde_json::from_slice(&body).unwrap();
    edited["layers"][1]["annotations"][KEY] =
        serde_json::json!(format!("sha256:{}", "ab".repeat(32)));
    let edited = serde_json::to_vec(&edited).unwrap();
    assert!(!sigstore::manifest_matches(
        &edited,
        &verified.manifest_digest
    ));
    {
        let mut blobs = a.reg.blobs.lock().unwrap();
        blobs.insert("manifest:v1".into(), edited.clone());
        blobs.insert(format!("manifest:{}", sha(&edited)), edited);
    }
    let reader = reader_of(&dirs, &a.host).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let e = reader
        .service
        .pull_with_client(&client_for(&[&a.host]), &format!("{}/built:v1", a.host), tx)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("Source image rejected"), "{e}");
    assert!(reader.db.list_images().await.unwrap().is_empty());
}
