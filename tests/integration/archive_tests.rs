// SPDX-License-Identifier: Apache-2.0
//! Saving, loading and importing images: the archives go through the pull
//! engine, so every digest is checked.

use crate::common::*;
use std::io::{Read, Write};
use velarx_content::layer::reproduce::StoredLayer;
use velarx_core::services::ImageService;
use velarx_proto::transfer::FailureClass;
use velarx_types::{ImageError, OciManifest};

const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";

fn items() -> Vec<Item> {
    vec![
        Item::Dir("etc/"),
        Item::File {
            name: "etc/hello",
            data: b"hello\n".to_vec(),
            chunk: 4096,
        },
        Item::File {
            name: "usr/big",
            data: (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect(),
            chunk: 65536,
        },
        Item::Symlink("etc/link", "hello"),
    ]
}

/// A service whose store has an image of two layers (gzip and
/// zstd:chunked) named `<host>/test:latest`.
async fn source() -> Env {
    let e = env().await;
    let first = build_gzip(&items());
    let second = build_chunked(&items()[..2]);
    e.publish(&[&first, &second], &[GZIP, ZSTD]);
    e.pull().await.unwrap();
    e
}

/// What `save` writes of `images`: the bytes of the archive.
async fn try_save(service: &ImageService, images: &[&str]) -> velarx_types::ImageResult<Vec<u8>> {
    use std::io::{Read, Seek};
    let named = service
        .save_names(&images.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        .await?;
    let mut file = tempfile::tempfile().unwrap();
    let path = velarx_core::services::PathPush {
        mode: velarx_content::dir_push::Mode::Archive,
        dest: std::sync::Arc::new(file.try_clone().unwrap().into()),
        names: Vec::new(),
        label: "test".into(),
    };
    service.save_images(&named, &path).await?;
    file.rewind().unwrap();
    let mut out = Vec::new();
    file.read_to_end(&mut out).unwrap();
    Ok(out)
}

async fn save(service: &ImageService, images: &[&str]) -> Vec<u8> {
    try_save(service, images).await.unwrap()
}

fn spooled(data: &[u8]) -> std::fs::File {
    let mut f = tempfile::tempfile().unwrap();
    f.write_all(data).unwrap();
    f
}

/// What a load of `data` is: a pull from the origin `archive:` that
/// `velarx-dir` serves, as the engine pulls it (`velarx load`, the podman
/// API).
async fn load(
    service: &ImageService,
    data: &[u8],
) -> velarx_types::ImageResult<Vec<velarx_core::services::LoadedImage>> {
    pull_from(service, "archive:", spooled(data)).await
}

/// A pull of `source` from the file or the directory `target`.
async fn pull_from(
    service: &ImageService,
    source: &str,
    target: impl Into<std::os::fd::OwnedFd>,
) -> velarx_types::ImageResult<Vec<velarx_core::services::LoadedImage>> {
    pull_origin_of(service, source, Some(target.into())).await
}

/// A pull of `source` from `target`, or from where the engine opens it.
async fn pull_origin_of(
    service: &ImageService,
    source: &str,
    target: Option<std::os::fd::OwnedFd>,
) -> velarx_types::ImageResult<Vec<velarx_core::services::LoadedImage>> {
    let origin = velarx_content::origin::Origin::parse(source).unwrap();
    // (the progress is told to nobody: a channel nobody reads is read
    // here)
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let loaded = service
        .pull_origin(
            &origin,
            target,
            &velarx_core::services::PullOptions::default(),
            tx,
        )
        .await;
    drain.abort();
    loaded
}

fn members(archive: &[u8]) -> Vec<String> {
    tar::Archive::new(archive)
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().to_string())
        .collect()
}

fn member(archive: &[u8], name: &str) -> Vec<u8> {
    let mut a = tar::Archive::new(archive);
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        if e.path().unwrap().to_string_lossy() == name {
            let mut out = Vec::new();
            e.read_to_end(&mut out).unwrap();
            return out;
        }
    }
    panic!("no {name}");
}

async fn same_layers(a: &Env, b: &Side, image: &str, other: &str) {
    let left = a.service.get(image).await.unwrap();
    let right = b.service.get(other).await.unwrap();
    assert_eq!(left.config_digest, right.config_digest);
    let lm: OciManifest = serde_json::from_str(&left.manifest).unwrap();
    let rm: OciManifest = serde_json::from_str(&right.manifest).unwrap();
    assert_eq!(lm.layers.len(), rm.layers.len());
    // (a layer of a table of contents has no diff id of its own: the
    // configuration's is the one its stream is checked against)
    let diffs = serde_json::from_str::<velarx_types::OciConfig>(&left.config)
        .unwrap()
        .rootfs
        .diff_ids;
    for ((l, r), diff) in lm.layers.iter().zip(&rm.layers).zip(&diffs) {
        let (from, to) = (
            StoredLayer::load_expecting(
                &a.db,
                &stored_key(&a.db, &l.digest).await,
                None,
                Some(diff),
            )
            .await
            .unwrap(),
            StoredLayer::load_expecting(
                &b.db,
                &stored_key(&a.db, &r.digest).await,
                None,
                Some(diff),
            )
            .await
            .unwrap(),
        );
        assert_eq!(from.diff_id, to.diff_id);
        let mut x = Vec::new();
        from.verified_stream(a.store.clone())
            .unwrap()
            .read_to_end(&mut x)
            .unwrap();
        let mut y = Vec::new();
        to.verified_stream(b.store.clone())
            .unwrap()
            .read_to_end(&mut y)
            .unwrap();
        assert_eq!(x, y);
    }
}

/// A `docker save` tarball: `manifest.json`, the configuration and the
/// layers (the files of a saved OCI archive, in Docker's names).
fn docker_archive(oci: &[u8]) -> Vec<u8> {
    let index: serde_json::Value = serde_json::from_slice(&member(oci, "index.json")).unwrap();
    let manifest_digest = index["manifests"][0]["digest"].as_str().unwrap();
    let blob = |digest: &str| member(oci, &format!("blobs/sha256/{}", &digest[7..]));
    let manifest: serde_json::Value = serde_json::from_slice(&blob(manifest_digest)).unwrap();
    let mut t = tar::Builder::new(Vec::new());
    let mut add = |name: &str, data: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        t.append_data(&mut h, name, data).unwrap();
    };
    let config = manifest["config"]["digest"].as_str().unwrap();
    add("config.json", &blob(config));
    let mut layers = Vec::new();
    for (i, l) in manifest["layers"].as_array().unwrap().iter().enumerate() {
        let name = format!("l{i}/layer.tar");
        add(&name, &blob(l["digest"].as_str().unwrap()));
        layers.push(name);
    }
    add(
        "manifest.json",
        &serde_json::to_vec(&serde_json::json!([
            {"Config": "config.json", "RepoTags": ["localhost/docker:v1"], "Layers": layers}
        ]))
        .unwrap(),
    );
    t.into_inner().unwrap()
}

#[tokio::test]
async fn test_a_docker_archive_is_loaded_as_an_oci_image() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let archive = docker_archive(&oci);

    let b = side().await;
    let loaded = load(&b.service, &archive).await.unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].names, ["localhost/docker:v1"]);
    // the image id is the digest of the configuration, as in the source
    // (`same_layers`), the manifest digest is the synthesised one
    same_layers(&a, &b, &name, "localhost/docker:v1").await;
    let original = a.service.get(&name).await.unwrap();
    let stored = b.service.get("localhost/docker:v1").await.unwrap();
    assert_ne!(stored.manifest_digest, original.manifest_digest);
    // what is stored is OCI, with the manifest made of the archive
    let manifest: serde_json::Value = serde_json::from_str(&stored.manifest).unwrap();
    assert_eq!(
        manifest["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_eq!(manifest["layers"].as_array().unwrap().len(), 2);
    let again = load(&b.service, &archive).await.unwrap();
    assert_eq!(again[0].id, loaded[0].id);
    assert_eq!(b.db.list_images().await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_a_docker_archive_with_a_modified_layer_is_refused() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let archive = docker_archive(&oci);
    let mut out = tar::Builder::new(Vec::new());
    let mut input = tar::Archive::new(&archive[..]);
    for entry in input.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().to_string();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if path == "l0/layer.tar" {
            // (the member is the gzip stream of the layer)
            let at = data.len() / 2;
            data[at] ^= 0xff;
        }
        let mut h = entry.header().clone();
        out.append_data(&mut h, &path, &data[..]).unwrap();
    }
    let b = side().await;
    let err = load(&b.service, &out.into_inner().unwrap())
        .await
        .unwrap_err();
    assert!(!matches!(err, ImageError::DockerFormat(_)), "{err}");
    assert!(b.db.list_images().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_a_docker_archive_naming_a_member_that_is_not_there_is_refused() {
    let a = source().await;
    let oci = save(&a.service, &[&format!("{}/test:latest", a.host)]).await;
    let archive = docker_archive(&oci);
    let mut out = tar::Builder::new(Vec::new());
    let mut input = tar::Archive::new(&archive[..]);
    for entry in input.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().to_string();
        if path == "l1/layer.tar" {
            continue;
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        let mut h = entry.header().clone();
        out.append_data(&mut h, &path, &data[..]).unwrap();
    }
    let b = side().await;
    let err = load(&b.service, &out.into_inner().unwrap())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("l1/layer.tar"), "{err}");
    assert!(b.db.list_images().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_docker_schema_2_in_an_oci_layout_is_loaded() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    // the manifest of the layout is Docker's schema 2
    let index: serde_json::Value = serde_json::from_slice(&member(&oci, "index.json")).unwrap();
    let old: Digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let docker = String::from_utf8(member(&oci, &format!("blobs/sha256/{}", old.hex())))
        .unwrap()
        .replace(
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        );
    let new = sha(docker.as_bytes());
    let mut out = tar::Builder::new(Vec::new());
    let mut input = tar::Archive::new(&oci[..]);
    for entry in input.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().to_string();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        let mut h = entry.header().clone();
        if path == "index.json" {
            data = String::from_utf8(data)
                .unwrap()
                .replace(&old.to_string(), &new.to_string())
                .into_bytes();
        } else if path == format!("blobs/sha256/{}", old.hex()) {
            continue;
        }
        h.set_size(data.len() as u64);
        out.append_data(&mut h, &path, &data[..]).unwrap();
    }
    let mut h = tar::Header::new_gnu();
    h.set_size(docker.len() as u64);
    h.set_mode(0o644);
    out.append_data(
        &mut h,
        format!("blobs/sha256/{}", new.hex()),
        docker.as_bytes(),
    )
    .unwrap();
    let archive = out.into_inner().unwrap();

    let b = side().await;
    load(&b.service, &archive).await.unwrap();
    // the manifest is kept as it was in the archive
    let images = b.db.list_images().await.unwrap();
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].manifest_digest, new);
}

#[tokio::test]
async fn test_oci_archive_round_trip_with_two_images() {
    let a = source().await;
    let first = format!("{}/test:latest", a.host);
    a.service.tag(&first, "localhost/second:v2").await.unwrap();
    let archive = save(&a.service, &[&first, "localhost/second:v2"]).await;

    let listing = members(&archive);
    for expected in ["oci-layout", "index.json", "blobs/sha256"] {
        assert!(
            listing.iter().any(|n| n.trim_end_matches('/') == expected),
            "{listing:?}"
        );
    }
    let index: serde_json::Value = serde_json::from_slice(&member(&archive, "index.json")).unwrap();
    assert_eq!(index["manifests"].as_array().unwrap().len(), 2);
    assert_eq!(
        index["manifests"][1]["annotations"]["org.opencontainers.image.ref.name"],
        "v2"
    );

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&archive).unwrap();
    let b = side().await;
    let loaded = load(&b.service, &gz.finish().unwrap()).await.unwrap();
    // (two names of one image: one image, loaded by both)
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].names.len(), 2, "{:?}", loaded[0].names);
    assert!(loaded[0].names.contains(&"localhost/second:v2".to_string()));
    same_layers(&a, &b, &first, "localhost/second:v2").await;
}

#[tokio::test]
async fn test_archive_with_a_modified_layer_is_refused() {
    let a = source().await;
    let archive = save(&a.service, &[&format!("{}/test:latest", a.host)]).await;
    let index: serde_json::Value = serde_json::from_slice(&member(&archive, "index.json")).unwrap();
    let manifest_digest = index["manifests"][0]["digest"].as_str().unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(&member(
        &archive,
        &format!("blobs/sha256/{}", &manifest_digest[7..]),
    ))
    .unwrap();
    let layer = format!(
        "blobs/sha256/{}",
        &manifest["layers"][0]["digest"].as_str().unwrap()[7..]
    );

    let mut out = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut out);
        let mut input = tar::Archive::new(&archive[..]);
        for entry in input.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            if path == layer {
                let at = data.len() / 2;
                data[at] ^= 0xff;
            }
            let mut h = entry.header().clone();
            builder.append_data(&mut h, &path, &data[..]).unwrap();
        }
        builder.finish().unwrap();
    }
    let b = side().await;
    let err = load(&b.service, &out).await.unwrap_err();
    // an OCI archive finds a blob by the digest of its content: the changed
    // layer is not there any more
    let message = err.to_string();
    assert!(
        message.contains("digest") || message.contains("is not in the archive"),
        "{err}"
    );
    assert!(b.db.list_images().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_invalid_archives_are_refused() {
    let b = side().await;
    for data in [b"not an archive".to_vec(), Vec::new(), {
        let mut t = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(1);
        t.append_data(&mut h, "random", &b"x"[..]).unwrap();
        t.into_inner().unwrap()
    }] {
        assert!(load(&b.service, &data).await.is_err());
    }
    assert!(b.db.list_images().await.unwrap().is_empty());
}

/// The party of a failure of the origin of a path, which names it.
fn party_of(e: &ImageError) -> Option<&str> {
    match e {
        ImageError::Transfer { party, .. } => Some(party),
        _ => None,
    }
}

/// An archive of `entries` (name, bytes).
fn tar_entries(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut t = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        t.append_data(&mut h, name, &data[..]).unwrap();
    }
    t.into_inner().unwrap()
}

/// The archive `oci` with the member `name` replaced by `data` (or the
/// archive cut where `name` is, with `None`).
fn with_member(oci: &[u8], name: &str, data: Option<Vec<u8>>) -> Vec<u8> {
    let mut out = tar::Builder::new(Vec::new());
    let mut input = tar::Archive::new(oci);
    for entry in input.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().to_string();
        let mut body = Vec::new();
        entry.read_to_end(&mut body).unwrap();
        if path == name {
            match &data {
                Some(d) => body = d.clone(),
                None => continue,
            }
        }
        let mut h = entry.header().clone();
        h.set_size(body.len() as u64);
        out.append_data(&mut h, &path, &body[..]).unwrap();
    }
    out.into_inner().unwrap()
}

/// What the helper that parses an archive does with one that is not: it
/// says so as a typed error of its party, writes nothing outside its
/// staging, and the engine goes on (the next load of a good archive works).
#[tokio::test]
async fn test_malformed_archives_are_typed_errors_of_the_helper_and_the_engine_goes_on() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let docker = docker_archive(&oci);
    let b = side().await;

    let mut bad: Vec<(&str, Vec<u8>)> = Vec::new();
    // cut in the middle of the layers
    bad.push(("truncated", oci[..oci.len() / 2].to_vec()));
    // a name that goes up, and one that is absolute, in `manifest.json`
    for member in ["../../../../etc/passwd", "/etc/passwd"] {
        let manifest = serde_json::to_vec(&serde_json::json!([
            {"Config": member, "RepoTags": ["x:1"], "Layers": ["l0/layer.tar"]}
        ]))
        .unwrap();
        bad.push((
            "a member that leaves the archive",
            with_member(&docker, "manifest.json", Some(manifest)),
        ));
    }
    // a `manifest.json` that names a layer the archive has not
    bad.push((
        "a missing layer",
        with_member(&docker, "l1/layer.tar", None),
    ));
    // an index larger than any index may be
    bad.push((
        "an oversized index",
        with_member(&oci, "index.json", Some(vec![b' '; 5 << 20])),
    ));
    // a member with a very long name
    bad.push((
        "a long name",
        tar_entries(&[(&"d/".repeat(3000), b"x".to_vec())]),
    ));
    // a tar of zeros that inflates past what an archive may
    let zeros = tar_entries(&[("bomb", vec![0u8; 200 << 20])]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&zeros).unwrap();
    bad.push(("a bomb", gz.finish().unwrap()));
    for (what, data) in bad {
        let e = load(&b.service, &data).await.unwrap_err();
        // (invalid content of the party `dir`: the engine asks nobody else)
        assert_eq!(party_of(&e), Some("dir"), "{what}: {e}");
        assert_eq!(e.class(), Some(FailureClass::Invalid), "{what}: {e}");
        assert!(!e.to_string().is_empty(), "{what}");
        assert!(b.db.list_images().await.unwrap().is_empty(), "{what}");
    }
    // the engine is as it was
    let loaded = load(&b.service, &oci).await.unwrap();
    assert_eq!(loaded.len(), 1);
}

/// A transport of `[[transports]]` that serves the one image of an archive
/// as what its location names: the fetcher side of a `s3://bucket/name`,
/// as a third party writes it.
struct ArchiveTransport {
    archive: velarx_content::archive::Archive,
    image: velarx_content::archive::ArchiveImage,
}

impl velarx_content::blob_fetch::Blobs for ArchiveTransport {
    fn open(
        &self,
        _: &velarx_content::serve_fetch::Scope,
        digest: &velarx_types::digest::Digest,
    ) -> Result<(Box<dyn Read + Send>, u64), velarx_content::fetcher::fetch::FetcherError> {
        let blob = self.archive.blob_reader(digest)?;
        let size = blob.size();
        Ok((Box::new(blob), size))
    }

    /// (the image the location names: the one of the archive)
    fn resolve(
        &self,
        _: &velarx_content::serve_fetch::Scope,
        _max: u64,
    ) -> Result<
        (velarx_types::digest::Digest, Option<String>),
        velarx_content::fetcher::fetch::FetcherError,
    > {
        Ok((self.image.digest, Some(self.image.media_type.clone())))
    }
}

/// `SCHEME://...` of a `[[transports]]` is an origin of pulls: the engine
/// asks its process for the manifest and the blobs, which it checks, and its
/// layers are unpacked there and replayed against the diff ids.  A scheme that
/// is none of the configuration's is refused by name.
#[tokio::test]
async fn test_a_transport_is_an_origin_of_pulls() {
    let a = source().await;
    let oci = save(&a.service, &[&format!("{}/test:latest", a.host)]).await;
    let dir = tempfile::tempdir().unwrap();
    let staging = std::fs::File::open(dir.path()).unwrap();
    let archive =
        velarx_content::archive::Archive::open(spooled(&oci), &staging, |_| 1 << 30).unwrap();
    let image = archive.images().unwrap().remove(0);
    let transport =
        velarx_content::blob_fetch::BlobFetch::new("s3", ArchiveTransport { archive, image });
    let socket = dir.path().join("s3.sock");
    let _served = velarx_content::serve_fetch::serve_in_thread(
        std::os::unix::net::UnixListener::bind(&socket).unwrap(),
        transport,
        velarx_content::activation::Limits::default(),
    )
    .unwrap();
    let b = env_transports(vec![velarx_config::TransportConfig {
        scheme: "s3".into(),
        socket: Some(socket),
        command: Vec::new(),
        idle_timeout_secs: 15,
        credentials: false,
    }])
    .await;
    let origin = |text: &str| velarx_content::origin::Origin::parse(text).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let loaded = b
        .service
        .pull_origin(
            &origin("s3://bucket/name:1"),
            None,
            &velarx_core::services::PullOptions::default(),
            tx.clone(),
        )
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    // (the same configuration: the image id is its digest)
    let original = a
        .service
        .get(&format!("{}/test:latest", a.host))
        .await
        .unwrap();
    let pulled = b.service.get(&loaded[0].id).await.unwrap();
    assert_eq!(original.config_digest, pulled.config_digest);
    assert_eq!(b.db.list_images().await.unwrap().len(), 1);
    let e = b
        .service
        .pull_origin(
            &origin("gs://bucket/name:1"),
            None,
            &velarx_core::services::PullOptions::default(),
            tx,
        )
        .await
        .unwrap_err();
    assert!(
        e.to_string()
            .contains("no transport is configured for gs://"),
        "{e}"
    );
    drain.abort();
}

/// The files of `dir` over HTTP, as a bucket or a web server serves them;
/// the paths asked for are logged.
async fn serve_static(
    dir: std::path::PathBuf,
) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = asked.clone();
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let (dir, log) = (dir.clone(), log.clone());
        async move {
            log.lock().unwrap().push(uri.path().to_string());
            match std::fs::read(dir.join(uri.path().trim_start_matches('/'))) {
                Ok(bytes) => (axum::http::StatusCode::OK, bytes),
                Err(_) => (axum::http::StatusCode::NOT_FOUND, Vec::new()),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (port, asked)
}

/// An image layout published as static files over HTTP is an origin of pulls
/// by `oci+http://` of the example `httplayout`, a `command` of
/// `[[transports]]`: it serves the pull and is gone when the pull ended.
#[tokio::test]
async fn test_a_layout_over_http_is_pulled_by_a_one_off_command() {
    let bin = built_binary("httplayout")
        .expect("no httplayout example: cargo build --example httplayout");
    let a = source().await;
    let oci = save(&a.service, &[&format!("{}/test:latest", a.host)]).await;
    let dir = tempfile::tempdir().unwrap();
    let layout = dir.path().join("layout");
    tar::Archive::new(&oci[..]).unpack(&layout).unwrap();
    // (the entry is named by a whole name, which `:v1` takes by its tag)
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(layout.join("index.json")).unwrap()).unwrap();
    index["manifests"][0]["annotations"] =
        serde_json::json!({"org.opencontainers.image.ref.name": "example.com/test:v1"});
    std::fs::write(
        layout.join("index.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();
    let (port, asked) = serve_static(dir.path().to_path_buf()).await;

    // the command is a script that notes its start, runs the example as its
    // child and then writes to a fifo, which the test reads: a line comes
    // when an example ended (the pull starts one, whose connections the
    // metadata and the layers share).  Both ends open the fifo to read and
    // write, so that neither waits for the other to open it.
    let (fifo, starts) = (dir.path().join("gone"), dir.path().join("starts"));
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let ended = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo)
        .unwrap();
    let script = dir.path().join("once");
    velarx_base::testing::write_script(&script, "echo >> \"$3\"\n\"$1\"\necho gone 1<> \"$2\"");
    let transport = |command: Vec<String>| velarx_config::TransportConfig {
        scheme: "oci+http".into(),
        socket: None,
        command,
        idle_timeout_secs: 15,
        credentials: false,
    };
    let path = |p: &std::path::Path| p.to_str().unwrap().to_string();
    let b = env_transports(vec![transport(vec![
        path(&script),
        path(&bin),
        path(&fifo),
        path(&starts),
    ])])
    .await;
    let url = format!("oci+http://127.0.0.1:{port}/layout");
    let loaded = pull_origin_of(&b.service, &format!("{url}:v1"), None)
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    let original = a
        .service
        .get(&format!("{}/test:latest", a.host))
        .await
        .unwrap();
    assert_eq!(
        original.config_digest,
        b.service.get(&loaded[0].id).await.unwrap().config_digest
    );
    let asked = asked.lock().unwrap().clone();
    assert!(
        asked.contains(&"/layout/index.json".to_string()),
        "{asked:?}"
    );
    assert!(
        asked.iter().any(|p| p.starts_with("/layout/blobs/sha256/")),
        "{asked:?}"
    );
    // every process of the pull is gone
    let started = std::fs::read_to_string(&starts).unwrap().lines().count();
    assert_eq!(started, 1, "the pull starts the command once");
    let gone = tokio::task::spawn_blocking(move || {
        std::io::BufRead::lines(std::io::BufReader::new(ended))
            .take(started)
            .map(Result::unwrap)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    assert_eq!(gone, vec!["gone"; started]);

    // the manifest named by its digest, and the only image of the layout
    let manifest_digest = index["manifests"][0]["digest"].as_str().unwrap();
    let d = env_transports(vec![transport(vec![path(&bin)])]).await;
    for location in [format!("{url}@{manifest_digest}"), url.clone()] {
        let loaded = pull_origin_of(&d.service, &location, None).await.unwrap();
        assert_eq!(
            original.config_digest,
            d.service.get(&loaded[0].id).await.unwrap().config_digest
        );
    }

    // an image the layout does not have, and a layer it lacks, fail the pull
    let c = env_transports(vec![transport(vec![path(&bin)])]).await;
    let e = pull_origin_of(&c.service, &format!("{url}:nope"), None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("0 images"), "{e}");
    let blob = |digest: &serde_json::Value| {
        layout
            .join("blobs/sha256")
            .join(digest.as_str().unwrap().trim_start_matches("sha256:"))
    };
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(blob(&index["manifests"][0]["digest"])).unwrap())
            .unwrap();
    std::fs::remove_file(blob(&manifest["layers"][0]["digest"])).unwrap();
    pull_origin_of(&c.service, &format!("{url}:v1"), None)
        .await
        .unwrap_err();
    assert!(c.db.list_images().await.unwrap().is_empty());
}

/// A layout directory, and a `dir:`, are read where they are.
#[tokio::test]
async fn test_a_layout_directory_and_a_dir_are_pulled_by_their_scheme() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let layout = tempfile::tempdir().unwrap();
    tar::Archive::new(&oci[..]).unpack(layout.path()).unwrap();
    let open = |p: &std::path::Path| std::fs::File::open(p).unwrap();
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(layout.path().join("index.json")).unwrap()).unwrap();
    let tag = index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"]
        .as_str()
        .unwrap()
        .to_string();

    // `oci:DIR:NAME` takes the image of that name and names it so
    let b = side().await;
    let e = pull_from(&b.service, "oci:/x:nope", open(layout.path()))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("no image named `nope`"), "{e}");
    let loaded = pull_from(&b.service, &format!("oci:/x:{tag}"), open(layout.path()))
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].names, [format!("docker.io/library/{tag}:latest")]);
    // a directory is no archive, and a file no directory
    let e = pull_from(&b.service, "oci-archive:/x", open(layout.path()))
        .await
        .unwrap_err();
    assert!(party_of(&e).is_some(), "{e}");
    let e = pull_from(&b.service, "oci:/x", spooled(&oci))
        .await
        .unwrap_err();
    assert!(party_of(&e).is_some(), "{e}");

    // `archive:` is either kind: a layout directory loads every image
    let c = side().await;
    let loaded = pull_from(&c.service, "archive:/x", open(layout.path()))
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    // `dir:` has one manifest and its blobs, named by their hex
    let digest = index["manifests"][0]["digest"].as_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let manifest =
        std::fs::read(layout.path().join(format!("blobs/sha256/{}", &digest[7..]))).unwrap();
    std::fs::write(dir.path().join("manifest.json"), &manifest).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
    let mut blobs = vec![parsed["config"]["digest"].as_str().unwrap().to_string()];
    blobs.extend(
        parsed["layers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["digest"].as_str().unwrap().to_string()),
    );
    for blob in blobs {
        std::fs::copy(
            layout.path().join(format!("blobs/sha256/{}", &blob[7..])),
            dir.path().join(&blob[7..]),
        )
        .unwrap();
    }
    let d = side().await;
    let loaded = pull_from(&d.service, "dir:/x", open(dir.path()))
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(loaded[0].names.is_empty());
}

/// A root file system in a directory is the one layer of an image, which is
/// the same image whenever and wherever it is made: its files are in the
/// store, and the layer is the tar of the directory.
#[tokio::test]
async fn test_a_root_file_system_directory_is_an_image_of_one_layer() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let at = |name: &str| root.path().join(name);
    std::fs::create_dir_all(at("etc")).unwrap();
    std::fs::create_dir_all(at("empty/dir")).unwrap();
    std::fs::write(at("etc/hello"), b"hello\n").unwrap();
    std::fs::write(at("etc/script"), b"exec data\n").unwrap();
    std::fs::set_permissions(at("etc/script"), std::fs::Permissions::from_mode(0o751)).unwrap();
    std::fs::hard_link(at("etc/hello"), at("etc/again")).unwrap();
    std::os::unix::fs::symlink("hello", at("etc/link")).unwrap();
    let open = |p: &std::path::Path| std::fs::File::open(p).unwrap();

    let a = side().await;
    let loaded = pull_from(&a.service, "rootfs:/x", open(root.path()))
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(loaded[0].names.is_empty());
    let image = a.service.get(&loaded[0].id).await.unwrap();
    let manifest: velarx_types::OciManifest = serde_json::from_str(&image.manifest).unwrap();
    assert_eq!(manifest.layers.len(), 1);
    let config: serde_json::Value = serde_json::from_str(&image.config).unwrap();
    assert_eq!(config["os"], "linux");
    let layers = a.db.get_image_layers(&loaded[0].id).await.unwrap();
    assert_eq!(layers.len(), 1);
    // the diff id is the digest of the tar of the directory, which has each
    // of its entries
    let diff = layers[0].diff_id.unwrap();
    assert_eq!(config["rootfs"]["diff_ids"], serde_json::json!([diff]));
    assert!(a.store.contains(&vid(b"hello\n")));
    assert!(a.store.contains(&vid(b"exec data\n")));

    // the same directory is the same image, in another store and again in
    // the same one
    let b = side().await;
    let again = pull_from(&b.service, "rootfs:/x", open(root.path()))
        .await
        .unwrap();
    assert_eq!(again[0].id, loaded[0].id);
    let stored = b.service.get(&again[0].id).await.unwrap();
    assert_eq!(stored.manifest_digest, image.manifest_digest);
    assert_eq!(stored.config, image.config);
    let twice = pull_from(&b.service, "rootfs:/x", open(root.path()))
        .await
        .unwrap();
    assert_eq!(twice[0].id, loaded[0].id);
    assert_eq!(b.db.list_images().await.unwrap().len(), 1);

    // another directory is another image; a file that is no tar is no root
    // file system
    std::fs::write(at("etc/hello"), b"hello!\n").unwrap();
    let other = pull_from(&b.service, "rootfs:/x", open(root.path()))
        .await
        .unwrap();
    assert_ne!(other[0].id, loaded[0].id);
    let e = pull_from(&b.service, "rootfs:/x", spooled(b"x"))
        .await
        .unwrap_err();
    assert!(party_of(&e).is_some(), "{e}");
}

/// A Docker daemon on a socket, as far as `docker save` goes: it answers
/// `GET /images/NAME/get` of `images` with the archive, in chunks, and an
/// image it has not with a 404.  It serves `connections` connections and
/// gives the request lines it got.
fn fake_daemon(
    socket: &std::path::Path,
    images: Vec<(&'static str, Vec<u8>)>,
    connections: usize,
) -> std::thread::JoinHandle<Vec<String>> {
    use std::io::BufRead;
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..connections {
            let (conn, _) = listener.accept().unwrap();
            let mut from = std::io::BufReader::new(&conn);
            let mut request = String::new();
            from.read_line(&mut request).unwrap();
            loop {
                let mut line = String::new();
                from.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            let name = request
                .split_whitespace()
                .nth(1)
                .and_then(|p| p.strip_prefix("/images/")?.strip_suffix("/get"))
                .unwrap_or_default()
                .to_string();
            let mut to = &conn;
            match images.iter().find(|(n, _)| *n == name) {
                Some((_, archive)) => {
                    to.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-tar\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
                    for chunk in archive.chunks(30_000) {
                        write!(to, "{:x}\r\n", chunk.len()).unwrap();
                        to.write_all(chunk).unwrap();
                        to.write_all(b"\r\n").unwrap();
                    }
                    to.write_all(b"0\r\n\r\n").unwrap();
                }
                None => {
                    let body = format!("{{\"message\":\"No such image: {name}\"}}\n");
                    write!(
                        to,
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                }
            }
            requests.push(request.trim_end().to_string());
        }
        requests
    })
}

/// The image a Docker daemon saves is pulled over the connection the engine
/// makes to the socket of `[pull] docker_socket`: the same layers as the
/// image the daemon saved, named as the archive names it; an image the
/// daemon has not is its message.
#[tokio::test]
async fn test_an_image_of_a_docker_daemon_is_pulled_from_its_socket() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let archive = docker_archive(&save(&a.service, &[&name]).await);
    let run = tempfile::tempdir().unwrap();
    let socket = run.path().join("docker.sock");
    let daemon = fake_daemon(&socket, vec![("localhost/docker:v1", archive)], 2);

    let b = side_with_pull(None, |pull| pull.docker_socket = socket.clone()).await;
    let loaded = pull_origin_of(&b.service, "docker-daemon:localhost/docker:v1", None)
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].names, ["localhost/docker:v1"]);
    same_layers(&a, &b, &name, "localhost/docker:v1").await;
    let e = pull_origin_of(&b.service, "docker-daemon:nope:1", None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("No such image: nope:1"), "{e}");
    assert_eq!(
        daemon.join().unwrap(),
        [
            "GET /images/localhost/docker:v1/get HTTP/1.1",
            "GET /images/nope:1/get HTTP/1.1"
        ]
    );
    // no daemon there: the engine says where it looked (the socket goes
    // too: a child another test forks may still hold the listener until it
    // execs, and a connection to it would be cut instead of refused)
    std::fs::remove_file(&socket).unwrap();
    let e = pull_origin_of(&b.service, "docker-daemon:localhost/docker:v1", None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("docker.sock"), "{e}");
}

#[tokio::test]
async fn test_saving_an_unknown_image_or_an_incomplete_store_fails() {
    let a = source().await;
    assert!(try_save(&a.service, &["localhost/nope:1"]).await.is_err());
    assert!(try_save(&a.service, &[]).await.is_err());
    // A lost file is found while writing, not silently skipped.
    a.store.remove(&vid(b"hello\n")).unwrap();
    let image = format!("{}/test:latest", a.host);
    assert!(try_save(&a.service, &[&image]).await.is_err());
}

fn rootfs_tar() -> Vec<u8> {
    tar_of(&items())
}

/// A tar, plain or compressed, is a root file system too: the image of
/// `rootfs:` of the file is of one layer whose diff id is the digest of the
/// tar, and the same image whenever it is pulled.
#[tokio::test]
async fn test_a_root_file_system_tar_is_an_image_of_one_layer() {
    let tar = rootfs_tar();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).unwrap();
    let gz = gz.finish().unwrap();
    let a = side().await;
    let mut ids = Vec::new();
    for bytes in [&tar, &gz] {
        let loaded = pull_from(&a.service, "rootfs:/x", spooled(bytes))
            .await
            .unwrap();
        assert_eq!(loaded.len(), 1);
        let image = a.service.get(&loaded[0].id).await.unwrap();
        let config: serde_json::Value = serde_json::from_str(&image.config).unwrap();
        assert_eq!(config["rootfs"]["diff_ids"], serde_json::json!([sha(&tar)]));
        let manifest: velarx_types::OciManifest = serde_json::from_str(&image.manifest).unwrap();
        assert_eq!(manifest.layers[0].digest, sha(bytes));
        assert!(a.store.contains(&vid(b"hello\n")));
        ids.push(loaded[0].id.clone());
    }
    // (another blob of the same layer is another image)
    assert_ne!(ids[0], ids[1]);
}

#[tokio::test]
async fn test_import_a_root_file_system() {
    let b = side().await;
    let tar = rootfs_tar();
    let id = b
        .service
        .import_tar(
            spooled(&tar),
            Some("myimg"),
            &[
                "ENV IMPORTED=yes".into(),
                "CMD [\"sh\",\"-c\",\"echo $IMPORTED\"]".into(),
            ],
            Some("a comment"),
        )
        .await
        .unwrap();
    let image = b.service.get("localhost/myimg:latest").await.unwrap();
    assert_eq!(image.id, id);
    // the manifest states the digest of the EROFS image of the layer
    let manifest: velarx_types::OciManifest = serde_json::from_str(&image.manifest).unwrap();
    let layers = b.db.get_image_layers(&id).await.unwrap();
    assert_eq!(
        manifest.layers[0].annotations["io.containers.composefs.digest"],
        layers[0].erofs.clone().unwrap()
    );
    let config: serde_json::Value = serde_json::from_str(&image.config).unwrap();
    assert_eq!(config["config"]["Env"], serde_json::json!(["IMPORTED=yes"]));
    assert_eq!(
        config["config"]["Cmd"],
        serde_json::json!(["sh", "-c", "echo $IMPORTED"])
    );
    assert_eq!(config["rootfs"]["diff_ids"], serde_json::json!([sha(&tar)]));
    assert_eq!(config["history"][0]["comment"], "a comment");
    assert!(b.store.contains(&vid(b"hello\n")));
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).unwrap();
    let id2 = b
        .service
        .import_tar(spooled(&gz.finish().unwrap()), None, &[], None)
        .await
        .unwrap();
    assert_ne!(id, id2);
    let layers = b.db.get_image_layers(&id2).await.unwrap();
    assert_eq!(layers[0].diff_id.as_ref(), Some(&sha(&tar)));
}

/// A tar of 4 KiB with a sparse entry of 64 MiB is imported without the
/// zeros ever being written: the file of the layer in the store has the
/// blocks of its data, and reads back as the file that was archived.
#[tokio::test]
async fn test_import_of_a_sparse_entry_leaves_the_holes() {
    use std::os::unix::fs::MetadataExt;
    let real: u64 = 64 << 20;
    let octal = |v: u64| {
        let mut b = [0u8; 12];
        b[..11].copy_from_slice(format!("{v:011o}").as_bytes());
        b
    };
    let mut h = tar::Header::new_gnu();
    h.set_path("hole").unwrap();
    h.set_entry_type(tar::EntryType::GNUSparse);
    h.set_size(1024);
    h.set_mode(0o644);
    {
        let g = h.as_gnu_mut().unwrap();
        g.realsize = octal(real);
        for (i, (off, len)) in [(0, 512), (real - 512, 512), (real, 0)].iter().enumerate() {
            g.sparse[i].offset = octal(*off);
            g.sparse[i].numbytes = octal(*len);
        }
    }
    h.set_cksum();
    let mut tar = h.as_bytes().to_vec();
    tar.extend([b'h'; 512]);
    tar.extend([b't'; 512]);
    tar.extend([0u8; 1024]);
    assert!(tar.len() < 4096 + 1024);
    let mut want = vec![0u8; real as usize];
    want[..512].fill(b'h');
    want[real as usize - 512..].fill(b't');

    let b = side().await;
    b.service
        .import_tar(spooled(&tar), Some("holes"), &[], None)
        .await
        .unwrap();
    let path = b.store.get_path(&vid(&want)).expect("the file is stored");
    assert_eq!(std::fs::read(&path).unwrap(), want);
    let probe = tempfile::tempfile_in(path.parent().unwrap()).unwrap();
    probe.set_len(1 << 20).unwrap();
    if probe.metadata().unwrap().blocks() > 0 {
        eprintln!("no holes in the file system of the store: skipped");
        return;
    }
    let blocks = std::fs::metadata(&path).unwrap().blocks();
    assert!(blocks * 512 < 1 << 20, "{blocks} blocks of 512 bytes");
}

#[tokio::test]
async fn test_import_of_nothing_is_an_empty_image() {
    let b = side().await;
    let id = b
        .service
        .import_tar(spooled(b""), Some("empty:1"), &[], None)
        .await
        .unwrap();
    let image = b.service.get(&id).await.unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&image.manifest).unwrap();
    assert_eq!(manifest["layers"].as_array().map(Vec::len), Some(1));
    assert!(b.service.get("localhost/empty:1").await.is_ok());
}

#[tokio::test]
async fn test_import_refuses_what_is_not_a_tar_or_a_bad_change() {
    let b = side().await;
    assert!(b
        .service
        .import_tar(spooled(b"junk junk junk"), None, &[], None)
        .await
        .is_err());
    assert!(b
        .service
        .import_tar(spooled(&rootfs_tar()), None, &["FROM scratch".into()], None)
        .await
        .is_err());
    assert!(b
        .service
        .import_tar(spooled(&rootfs_tar()), Some("img@sha256:00"), &[], None)
        .await
        .is_err());
    assert!(b.db.list_images().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_matching_tag_follows_short_names() {
    let b = side().await;
    let id = b
        .service
        .import_tar(spooled(&rootfs_tar()), Some("foo"), &[], None)
        .await
        .unwrap();
    b.db.insert_image_tag(&velarx_db::ImageTag {
        repository: "quay.io/libpod/alpine".into(),
        tag: "latest".into(),
        image_id: id.clone(),
    })
    .await
    .unwrap();
    let repo = |r: &str| {
        let s = b.service.clone();
        let id = id.clone();
        let r = r.to_string();
        async move {
            let tags = s.get_tags(&id).await.unwrap();
            s.matching_tag(&r, &tags).map(|t| t.repository)
        }
    };
    assert_eq!(repo("foo").await.as_deref(), Some("localhost/foo"));
    assert_eq!(
        repo("localhost/foo:latest").await.as_deref(),
        Some("localhost/foo")
    );
    assert_eq!(
        repo("alpine").await.as_deref(),
        Some("quay.io/libpod/alpine")
    );
    assert_eq!(repo("docker.io/library/foo").await, None);
    assert_eq!(repo("foo:other").await, None);
}

#[tokio::test]
async fn test_import_for_a_platform() {
    let b = side().await;
    let platform = velarx_registry::target::Platform {
        os: "linux".into(),
        arch: "arm64".into(),
        variant: Some("v8".into()),
    };
    let id = b
        .service
        .import_tar_for(
            spooled(&rootfs_tar()),
            Some("arm:1"),
            &[],
            None,
            Some(&platform),
            None,
        )
        .await
        .unwrap();
    let image = b.service.get(&id).await.unwrap();
    let config: serde_json::Value = serde_json::from_str(&image.config).unwrap();
    assert_eq!(config["architecture"], "arm64");
    assert_eq!(config["os"], "linux");
    assert_eq!(config["variant"], "v8");
}

/// `import --digest sha512`: the layer, its diff id, the configuration and
/// the manifest are SHA-512, and the id has 128 digits.
#[tokio::test]
async fn test_import_with_sha512_digests() {
    use velarx_types::digest::{Algorithm, Digest};
    let b = side().await;
    let tar = rootfs_tar();
    for (digest, alg, len) in [
        (Some("sha512"), Algorithm::Sha512, 128),
        (Some("sha256"), Algorithm::Sha256, 64),
        (None, Algorithm::Sha256, 64),
    ] {
        let id = b
            .service
            .import_tar_for(spooled(&tar), None, &[], None, None, digest)
            .await
            .unwrap();
        assert_eq!(id.len(), len);
        let image = b.service.get(&id).await.unwrap();
        assert_eq!(image.manifest_digest.alg(), alg);
        assert_eq!(image.manifest_digest.hex(), id);
        let m: velarx_types::OciManifest = serde_json::from_str(&image.manifest).unwrap();
        assert_eq!(m.config.digest, Digest::of(alg, image.config.as_bytes()));
        assert_eq!(m.layers[0].digest, Digest::of(alg, &tar));
        let config: serde_json::Value = serde_json::from_str(&image.config).unwrap();
        assert_eq!(
            config["rootfs"]["diff_ids"][0],
            Digest::of(alg, &tar).to_string()
        );
    }
    let e = b
        .service
        .import_tar_for(spooled(&tar), None, &[], None, None, Some("md5"))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("unknown digest algorithm `md5`"), "{e}");
}

/// A tarball received is written to a file with no name in the staging
/// area: the file is not on the disk once it is closed.
#[tokio::test]
async fn test_a_received_tarball_has_no_name() {
    let e = env().await;
    let mut f = e.service.spool().unwrap();
    f.write_all(&[1u8; 1 << 20]).unwrap();
    assert_eq!(e.staged_leftovers(), 0);
    drop(f);
    assert_eq!(e.staged_leftovers(), 0);
}

/// A service whose policy is `transports` (the JSON of the `transports`
/// object) and whose default is `default`; the directory holds the file.
async fn with_policy(default: &str, transports: &str) -> (tempfile::TempDir, Side) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("policy.json");
    std::fs::write(
        &file,
        format!(r#"{{"default": [{{"type": "{default}"}}], "transports": {transports}}}"#),
    )
    .unwrap();
    let side = side_with_pull(None, |pull| pull.policy_path = Some(file)).await;
    (dir, side)
}

const ACCEPT: &str = r#"[{"type": "insecureAcceptAnything"}]"#;

/// What every source is judged by: a load of either kind of archive and an
/// import are refused by a default of `reject` that opens nothing, and
/// each goes on once its own transport is opened (`oci-archive`,
/// `docker-archive`, `tarball`).  A refusal stores nothing.
#[tokio::test]
async fn test_a_load_and_an_import_are_judged_by_the_policy_of_their_transport() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let docker = docker_archive(&oci);
    let tar = rootfs_tar();

    let (_d, closed) = with_policy("reject", "{}").await;
    for (what, archive, transport) in [
        ("oci", &oci, "oci-archive"),
        ("docker", &docker, "docker-archive"),
    ] {
        let e = load(&closed.service, archive)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("signature policy") && e.contains(transport),
            "{what}: {e}"
        );
    }
    let e = closed
        .service
        .import_tar(spooled(&tar), Some("x"), &[], None)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("signature policy") && e.contains("tarball"),
        "{e}"
    );
    let e = pull_from(&closed.service, "rootfs:/x", spooled(&tar))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("signature policy") && e.contains("tarball"),
        "{e}"
    );
    assert!(closed.db.list_images().await.unwrap().is_empty());

    // only the kind that is opened goes on
    let (_d, only_oci) =
        with_policy("reject", &format!(r#"{{"oci-archive": {{"": {ACCEPT}}}}}"#)).await;
    assert_eq!(load(&only_oci.service, &oci).await.unwrap().len(), 1);
    let e = load(&only_oci.service, &docker)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("docker-archive"), "{e}");
    let (_d, only_docker) = with_policy(
        "reject",
        &format!(r#"{{"docker-archive": {{"": {ACCEPT}}}}}"#),
    )
    .await;
    assert_eq!(load(&only_docker.service, &docker).await.unwrap().len(), 1);
    let e = load(&only_docker.service, &oci)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("oci-archive"), "{e}");
    let (_d, tarball) = with_policy("reject", &format!(r#"{{"tarball": {{"": {ACCEPT}}}}}"#)).await;
    tarball
        .service
        .import_tar(spooled(&tar), Some("x"), &[], None)
        .await
        .unwrap();
    assert_eq!(tarball.db.list_images().await.unwrap().len(), 1);
}

/// The scope of a path is the path the kernel gives the descriptor: the
/// directory above it refuses, also when the client opened the file
/// through a link, and a path outside it does not.
#[tokio::test]
async fn test_the_scope_of_a_path_is_where_the_file_is() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let layout = tempfile::tempdir().unwrap();
    tar::Archive::new(&oci[..]).unpack(layout.path()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let archive = root_path.join("a.tar");
    std::fs::write(&archive, &oci).unwrap();
    let link = root_path.join("link.tar");
    std::os::unix::fs::symlink(&archive, &link).unwrap();
    let layout_path = layout.path().canonicalize().unwrap();
    let scoped = |transport: &str, scope: &std::path::Path, what: &str| {
        format!(
            r#"{{"{transport}": {{"": {ACCEPT}, "{}": [{{"type": "{what}"}}]}}}}"#,
            scope.display()
        )
    };
    let open = |p: &std::path::Path| std::fs::File::open(p).unwrap();

    for (source, path) in [
        ("oci-archive:/x", &archive),
        ("oci-archive:/x", &link),
        ("archive:/x", &archive),
    ] {
        let transport = "oci-archive";
        let (_d, refused) = with_policy(
            "insecureAcceptAnything",
            &scoped(transport, &root_path, "reject"),
        )
        .await;
        let e = pull_from(&refused.service, source, open(path))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!("scope {}", root_path.display())),
            "{source} {e}"
        );
        assert!(refused.db.list_images().await.unwrap().is_empty());
        // a scope beside it is not the file's
        let (_d, beside) = with_policy(
            "insecureAcceptAnything",
            &scoped(transport, &layout_path, "reject"),
        )
        .await;
        assert_eq!(
            pull_from(&beside.service, source, open(path))
                .await
                .unwrap()
                .len(),
            1
        );
    }
    // a directory: `oci:` and the load of a layout
    for source in ["oci:/x", "archive:/x"] {
        let (_d, refused) = with_policy(
            "insecureAcceptAnything",
            &scoped("oci", &layout_path, "reject"),
        )
        .await;
        let e = pull_from(&refused.service, source, open(&layout_path))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!("scope {}", layout_path.display())),
            "{source} {e}"
        );
        let (_d, beside) = with_policy(
            "insecureAcceptAnything",
            &scoped("oci", &root_path, "reject"),
        )
        .await;
        assert_eq!(
            pull_from(&beside.service, source, open(&layout_path))
                .await
                .unwrap()
                .len(),
            1
        );
    }
    // an upload has no path: only the scope of the transport applies
    let (_d, spooled_only) = with_policy(
        "insecureAcceptAnything",
        &scoped("oci-archive", &root_path, "reject"),
    )
    .await;
    assert_eq!(load(&spooled_only.service, &oci).await.unwrap().len(), 1);
}

/// Without a policy file nothing is judged: every source is accepted.
#[tokio::test]
async fn test_without_a_policy_file_every_source_is_accepted() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let docker = docker_archive(&oci);
    let layout = tempfile::tempdir().unwrap();
    tar::Archive::new(&oci[..]).unpack(layout.path()).unwrap();
    let open = |p: &std::path::Path| std::fs::File::open(p).unwrap();

    let b = side().await;
    assert_eq!(load(&b.service, &oci).await.unwrap().len(), 1);
    assert_eq!(load(&b.service, &docker).await.unwrap().len(), 1);
    assert_eq!(
        pull_from(&b.service, "oci-archive:/x", spooled(&oci))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        pull_from(&b.service, "docker-archive:/x", spooled(&docker))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        pull_from(&b.service, "oci:/x", open(layout.path()))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        pull_from(&b.service, "rootfs:/x", spooled(&rootfs_tar()))
            .await
            .unwrap()
            .len(),
        1
    );
    b.service
        .import_tar(spooled(&rootfs_tar()), Some("x"), &[], None)
        .await
        .unwrap();
}

/// `data` compressed by the system program `program` (`xz` or `bzip2`), or
/// none when it is not installed.
fn compressed(program: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut child = std::process::Command::new(program)
        .arg("-c")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take().unwrap();
    let data = data.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&data));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    out.status.success().then_some(out.stdout)
}

/// An archive for `load` and a root file system for `import` may be xz or
/// bzip2 compressed, known by their first bytes: the image is the one the
/// plain tar makes (the same id, the same layer), and a cut archive fails.
#[tokio::test]
async fn test_xz_and_bzip2_archives_are_loaded_and_imported() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let tar = rootfs_tar();
    let plain = side().await;
    let loaded = load(&plain.service, &oci).await.unwrap();
    let id = plain
        .service
        .import_tar(spooled(&tar), None, &[], None)
        .await
        .unwrap();
    let layers = plain.db.get_image_layers(&id).await.unwrap();
    let mut tried = 0;
    for program in ["xz", "bzip2"] {
        let (Some(archive), Some(root)) = (compressed(program, &oci), compressed(program, &tar))
        else {
            eprintln!("skipped: no {program}");
            continue;
        };
        tried += 1;
        let b = side().await;
        let got = load(&b.service, &archive).await.unwrap();
        assert_eq!(got[0].id, loaded[0].id, "{program}");
        let got = pull_from(&b.service, "oci-archive:/x", spooled(&archive))
            .await
            .unwrap();
        assert_eq!(got[0].id, loaded[0].id, "{program}");
        // an import: the layer is the plain tar
        let imported = b
            .service
            .import_tar(spooled(&root), None, &[], None)
            .await
            .unwrap();
        let theirs = b.db.get_image_layers(&imported).await.unwrap();
        assert_eq!(theirs[0].diff_id, layers[0].diff_id, "{program}");
        let digest_of = |image: velarx_db::ImageRecord| {
            serde_json::from_str::<OciManifest>(&image.manifest)
                .unwrap()
                .layers[0]
                .digest
                .to_string()
        };
        assert_eq!(
            digest_of(b.service.get(&imported).await.unwrap()),
            digest_of(plain.service.get(&id).await.unwrap()),
            "{program}: the layer is the plain tar"
        );
        let rootfs = pull_from(&b.service, "rootfs:/x", spooled(&root))
            .await
            .unwrap();
        assert_eq!(rootfs.len(), 1);
        // cut: the program says it
        let cut = &archive[..archive.len() / 2];
        let e = load(&b.service, cut).await.unwrap_err().to_string();
        assert!(!e.is_empty(), "{program}: a cut archive is refused");
    }
    if tried == 0 {
        eprintln!("skipped: neither xz nor bzip2 is installed");
    }
}

/// The archive `a` with the members of `b` after its own.
fn merged(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = tar::Builder::new(Vec::new());
    for archive in [a, b] {
        for entry in tar::Archive::new(archive).entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().to_string();
            let mut body = Vec::new();
            entry.read_to_end(&mut body).unwrap();
            let mut h = entry.header().clone();
            out.append_data(&mut h, &path, &body[..]).unwrap();
        }
    }
    out.into_inner().unwrap()
}

/// A scheme that names a kind reads that kind only, whatever the other
/// files of the archive say: an OCI archive is no `docker-archive:`, a
/// docker one no `oci-archive:`, and one with both files is either.
#[tokio::test]
async fn test_a_named_scheme_reads_the_kind_it_names() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let docker = docker_archive(&oci);
    let both = merged(&oci, &docker);
    for (scheme, wrong) in [("oci-archive:/x", &docker), ("docker-archive:/x", &oci)] {
        let b = side().await;
        let e = pull_from(&b.service, scheme, spooled(wrong))
            .await
            .unwrap_err()
            .to_string();
        assert!(!e.is_empty(), "{scheme}");
        assert!(b.db.list_images().await.unwrap().is_empty(), "{scheme}");
        // the policy of the word is the one that judges: a policy that
        // rejects the other transport does not decide it
        let right = if scheme == "oci-archive:/x" {
            &oci
        } else {
            &docker
        };
        assert_eq!(
            pull_from(&b.service, scheme, spooled(right))
                .await
                .unwrap()
                .len(),
            1,
            "{scheme}"
        );
        let c = side().await;
        assert_eq!(
            pull_from(&c.service, scheme, spooled(&both))
                .await
                .unwrap()
                .len(),
            1,
            "{scheme}: both files"
        );
    }
}

/// The reference the daemon is asked for is the one the policy judged: a
/// bare name has `:latest` added once, a tag, a digest and an image id are
/// as they are, and a short id is a name like another.
#[tokio::test]
async fn test_the_daemon_is_asked_for_the_reference_that_was_judged() {
    let run = tempfile::tempdir().unwrap();
    let socket = run.path().join("docker.sock");
    let digest = format!("foo@sha256:{}", "ab".repeat(32));
    let id = "cd".repeat(32);
    let wanted = [
        ("foo", "foo:latest"),
        ("foo:bad", "foo:bad"),
        (digest.as_str(), digest.as_str()),
        (id.as_str(), id.as_str()),
        ("abc123", "abc123:latest"),
    ];
    let daemon = fake_daemon(&socket, Vec::new(), wanted.len());
    let b = side_with_pull(None, |pull| pull.docker_socket = socket.clone()).await;
    for (selector, _) in wanted {
        let e = pull_origin_of(&b.service, &format!("docker-daemon:{selector}"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("No such image"), "{selector}: {e}");
    }
    let asked: Vec<String> = daemon.join().unwrap();
    let expected: Vec<String> = wanted
        .iter()
        .map(|(_, sent)| format!("GET /images/{sent}/get HTTP/1.1"))
        .collect();
    assert_eq!(asked, expected);
    // the policy judges the name that is asked for
    let (_d, refused) = with_policy(
        "insecureAcceptAnything",
        &format!(r#"{{"docker-daemon": {{"": {ACCEPT}, "docker.io/library/foo:latest": [{{"type": "reject"}}]}}}}"#),
    )
    .await;
    let e = pull_origin_of(&refused.service, "docker-daemon:foo", None)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("docker.io/library/foo:latest"), "{e}");
}

/// A tar of one file of `blocks` copies of one random block of 4 KiB:
/// it compresses to little, and the compressed form again.
fn repetitive_tar(blocks: usize) -> Vec<u8> {
    let block: Vec<u8> = (0..4096u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    let data: Vec<u8> = block.iter().copied().cycle().take(4096 * blocks).collect();
    tar_entries(&[("pad", data)])
}

fn gzipped(data: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(data).unwrap();
    gz.finish().unwrap()
}

/// What an xz file around a gzip one may inflate to is held to the size of
/// the file that was handed over, not to the size of the gzip one: a small
/// `.tar.gz.xz` whose whole ratio is over the limit is refused although each
/// step of it is under, and a normal one loads.
#[tokio::test]
async fn test_a_compressed_archive_inside_xz_is_limited_by_the_file_handed_over() {
    let a = source().await;
    let name = format!("{}/test:latest", a.host);
    let oci = save(&a.service, &[&name]).await;
    let Some(normal) = compressed("xz", &gzipped(&oci)) else {
        eprintln!("skipped: no xz");
        return;
    };
    let ok = side().await;
    assert_eq!(load(&ok.service, &normal).await.unwrap().len(), 1);
    assert_eq!(
        pull_from(
            &ok.service,
            "rootfs:/x",
            spooled(&compressed("xz", &gzipped(&rootfs_tar())).unwrap())
        )
        .await
        .unwrap()
        .len(),
        1
    );

    const RATIO: u64 = 200;
    let (padded, tar) = (merged(&oci, &repetitive_tar(256)), repetitive_tar(256));
    for (what, tar) in [("an archive", padded), ("a root file system", tar)] {
        let gz = gzipped(&tar);
        let xz = compressed("xz", &gz).unwrap();
        let (t, g, x) = (tar.len() as u64, gz.len() as u64, xz.len() as u64);
        // each step alone is under the limit, the two together are not
        assert!(g <= RATIO * x, "{what}: xz step {g} {x}");
        assert!(t <= RATIO * g, "{what}: gzip step {t} {g}");
        assert!(t > RATIO * x, "{what}: whole {t} {x}");
        let b = side_with_pull(None, |pull| {
            pull.max_inflate_ratio = RATIO;
            pull.inflate_floor_mib = 0;
        })
        .await;
        let source = if what == "an archive" {
            "archive:/x"
        } else {
            "rootfs:/x"
        };
        let e = pull_from(&b.service, source, spooled(&xz))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("larger than") || e.contains("limit"),
            "{what}: {e}"
        );
        // the gzip file alone is under its limit
        assert!(
            pull_from(&b.service, source, spooled(&gz)).await.is_ok(),
            "{what}: the gzip alone"
        );
    }
}
