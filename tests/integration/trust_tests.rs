// SPDX-License-Identifier: Apache-2.0
//! The chain of trust, link by link: what is changed at one link is refused
//! there, whoever reads it next.

use crate::common::*;
use crate::signing_tests::{signer, Dirs};
use velarx_core::services::{CommitOptions, PushOptions};
use velarx_types::OciManifest;

const ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

/// Change the rows of the store as whoever writes its database does.
async fn sql(e: &Env, statement: String) {
    let changed =
        e.db.conn()
            .call(move |c| Ok(c.execute(&statement, [])?))
            .await
            .unwrap();
    assert_eq!(changed, 1);
}

fn file(name: &'static str, data: &[u8]) -> Item {
    Item::File {
        name,
        data: data.to_vec(),
        chunk: 4096,
    }
}

/// A stored image that is not the one its digests name is neither pushed,
/// signed or not, nor committed on, squashed or not: the error names the
/// image and says what repairs it, and a new pull does.
#[tokio::test]
async fn a_changed_image_is_not_pushed_nor_committed_and_a_pull_repairs_it() {
    let dirs = Dirs::new();
    let e = env_with(dirs.config()).await;
    dirs.allow(&e.host, "copy");
    e.publish(
        &[
            &build_gzip(&[file("one", b"1")]),
            &build_gzip(&[file("two", b"2")]),
        ],
        &[GZIP, GZIP],
    );
    let id = e.pull().await.unwrap().id;
    let name = format!("{}/test:latest", e.host);
    let push = |sign: bool| {
        let options = PushOptions {
            destination: Some(format!("{}/copy:v1", e.host)),
            sign: sign.then(signer),
            ..PushOptions::default()
        };
        let (service, client, name) = (&e.service, e.client(), name.clone());
        async move { service.push_with_client(&client, &name, &options).await }
    };
    let commit = |squash_all: bool| {
        let options = CommitOptions {
            squash_all,
            // (the same image each time)
            created: Some("2024-01-01T00:00:00Z".into()),
            ..CommitOptions::default()
        };
        let (service, name) = (&e.service, name.clone());
        async move { service.commit_dir(Some(&name), None, &options).await }
    };
    let images = || async { e.db.list_images().await.unwrap().len() };

    for (what, statement, said) in [
        (
            "configuration",
            "UPDATE images SET config = replace(config, 'linux', 'linuz') WHERE id = 'ID'",
            "the stored configuration of image SHORT hashes to",
        ),
        (
            "manifest",
            "UPDATE images SET manifest = manifest || ' ' WHERE id = 'ID'",
            "the stored manifest of image SHORT is not the one its id names",
        ),
        (
            "a layer for another",
            "UPDATE image_layers SET layer_id = (SELECT layer_id FROM image_layers
                WHERE image_id = 'ID' AND layer_index = 1)
             WHERE image_id = 'ID' AND layer_index = 0",
            "the layers of image SHORT are not those of its manifest",
        ),
        (
            "a layer more",
            "INSERT INTO image_layers (image_id, layer_id, layer_index)
             SELECT image_id, layer_id, 2 FROM image_layers
             WHERE image_id = 'ID' AND layer_index = 1",
            "the layers of image SHORT are not those of its manifest",
        ),
    ] {
        let before = images().await;
        sql(&e, statement.replace("ID", &id)).await;
        let refused = |by: &str, e: String| {
            assert!(
                e.contains(&format!("{name}: {}", said.replace("SHORT", &id[..12])))
                    && e.ends_with(
                        "the store was modified; pull or load the image again, or build it with --no-cache"
                    ),
                "{what}, {by}: {e}"
            );
        };
        for sign in [false, true] {
            refused("push", push(sign).await.unwrap_err().to_string());
        }
        for squash in [false, true] {
            refused("commit", commit(squash).await.unwrap_err().to_string());
        }
        // (what a build copies from it, and a list that is given it)
        let record = e.service.get(&id).await.unwrap();
        assert!(e.service.layer_tocs(&record).await.is_err(), "{what}");
        let images_of_list = [format!("containers-storage:{name}")];
        let (add, none) = (Default::default(), Default::default());
        let list = e
            .service
            .manifest_create("list", &images_of_list, &add, &none, false, None)
            .await;
        refused("manifest add", list.unwrap_err().to_string());
        assert_eq!(e.reg.logged("PUT"), 0, "{what}: nothing is pushed");
        assert_eq!(images().await, before, "{what}: nothing is committed");
        assert_eq!(e.pull().await.unwrap().id, id);
        commit(false)
            .await
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        commit(true).await.unwrap_or_else(|e| panic!("{what}: {e}"));
    }
    push(false).await.unwrap();
    push(true).await.unwrap();
    assert!(e.reg.logged("PUT") > 0);
}

/// An image a registry has, named by the digest of an index of indexes: the
/// digests of its links, from the one the user names down to the layers.
struct Published {
    outer: Digest,
    inner: Digest,
    manifest: Digest,
    config: Digest,
    /// A layer that is fetched whole, and one that is by its chunks
    gzip: Digest,
    chunked: Digest,
}

const CHUNK: usize = 8192;

/// The content of the file of the layer of chunks.
fn chunks() -> Vec<u8> {
    (0..50_000u32).map(|i| (i % 253) as u8).collect()
}

/// Publish it: the instance is the zstd one, listed second.
fn publish(e: &Env) -> Published {
    let gzip = build_gzip(&[file("one", b"1")]);
    let chunked = build_chunked(&[Item::File {
        name: "chunks",
        data: chunks(),
        chunk: CHUNK,
    }]);
    let arch = velarx_registry::target::host_arch();
    let layers = [&gzip, &chunked];
    let manifest = publish_arch(&e.reg, &layers, &[GZIP, ZSTD], arch, "*");
    let entry = |digest: Digest, kind: &str| {
        serde_json::json!({
            "mediaType": format!("application/vnd.oci.image.{kind}.v1+json"),
            "digest": digest, "size": 1,
            "platform": {"architecture": arch, "os": "linux"},
        })
    };
    let index = |entries: &[serde_json::Value]| {
        let index = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": entries,
        });
        let index = index.to_string().into_bytes();
        let digest = sha(&index);
        let mut blobs = e.reg.blobs.lock().unwrap();
        blobs.insert(format!("manifest:{digest}"), index);
        digest
    };
    let mut zstd = entry(manifest, "manifest");
    zstd["annotations"][velarx_registry::target::ZSTD_INSTANCE] = "true".into();
    let inner = index(&[entry(sha(b"the gzip instance"), "manifest"), zstd]);
    let outer = index(&[entry(inner, "index")]);
    let blobs = e.reg.blobs.lock().unwrap();
    let read: OciManifest =
        serde_json::from_slice(&blobs[&format!("manifest:{manifest}")]).unwrap();
    Published {
        outer,
        inner,
        manifest,
        config: read.config.digest,
        gzip: sha(&gzip.blob),
        chunked: sha(&chunked.blob),
    }
}

/// Pull the image by the digest of its outer index.
async fn pull(e: &Env, image: &Published) -> Result<String, velarx_types::ImageError> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let name = format!("{}/test@{}", e.host, image.outer);
    let pulled = e.service.pull_with_client(&e.client(), &name, tx).await?;
    Ok(pulled.id)
}

/// A registry that gives other bytes for one link of an image, whichever it
/// is, is refused with the link named, and nothing is recorded.
#[tokio::test]
async fn a_pull_refuses_each_link_that_is_not_the_one_named() {
    type Link = fn(&Published) -> (String, Digest);
    let links: [(&str, Link); 7] = [
        ("nothing", |_| (String::new(), sha(b""))),
        ("index", |p| (format!("manifest:{}", p.outer), p.outer)),
        ("nested index", |p| {
            (format!("manifest:{}", p.inner), p.inner)
        }),
        ("manifest", |p| {
            (format!("manifest:{}", p.manifest), p.manifest)
        }),
        ("configuration", |p| (p.config.to_string(), p.config)),
        ("layer", |p| (p.gzip.to_string(), p.gzip)),
        ("chunk", |p| (p.chunked.to_string(), p.chunked)),
    ];
    for (link, key) in links {
        let e = env().await;
        let image = publish(&e);
        let (key, digest) = key(&image);
        if let Some(bytes) = e.reg.blobs.lock().unwrap().get_mut(&key) {
            let len = bytes.len();
            match link {
                // (another document that would be read as well)
                "index" | "nested index" | "manifest" => bytes.push(b' '),
                "configuration" => {
                    let text = String::from_utf8(bytes.clone()).unwrap();
                    *bytes = text.replace("linux", "linuz").into_bytes();
                }
                "layer" => *bytes = build_gzip(&[file("one", b"2")]).blob,
                // (another chunk in its place, good by itself)
                _ => {
                    let good = frame(&chunks()[..CHUNK]);
                    let at = bytes.windows(good.len()).position(|w| w == good).unwrap();
                    let mut other = chunks()[..CHUNK].to_vec();
                    other.reverse();
                    bytes.splice(at..at + good.len(), frame(&other));
                }
            }
            assert!(
                bytes.len().abs_diff(len) <= 16,
                "{link}: {} {len}",
                bytes.len()
            );
        }
        let pulled = pull(&e, &image).await;
        let images = e.db.list_images().await.unwrap().len();
        if link == "nothing" {
            assert_eq!(pulled.unwrap(), image.manifest.hex());
            assert_eq!(images, 1);
            continue;
        }
        let error = pulled.unwrap_err().to_string();
        assert!(error.contains(&digest.to_string()), "{link}: {error}");
        assert_eq!(images, 0, "{link}");
    }
}

/// A link that is changed in the store after the pull is refused by the check
/// of a start, with what it is said, and accepted again once it is as it was;
/// the image is the zstd instance, listed second, of an index in an index.
#[tokio::test]
async fn a_start_refuses_each_link_that_was_changed_in_the_store() {
    let e = env().await;
    let image = publish(&e);
    let id = pull(&e, &image).await.unwrap();
    let check = || async {
        let (record, layers) = (
            e.service.get(&id).await.unwrap(),
            e.db.get_image_layers(&id).await.unwrap(),
        );
        e.service
            .verify_pinned("img", &image.outer, "option", &record, &layers)
            .await
            .map(|verified| verified.manifest().digest())
            .map_err(|e| e.to_string())
    };
    assert_eq!(check().await.unwrap(), image.manifest);
    let index = |digest: Digest| {
        let change = |to: &str| {
            format!("UPDATE store_settings SET value = {to} WHERE key = 'index:{digest}'")
        };
        let back = change("substr(value, 1, length(value) - 1)");
        let said = format!("the stored index {digest} hashes to");
        (change("value || ' '"), back, said)
    };
    let row = |column: &str, said: &str| {
        let change = |to: String| format!("UPDATE images SET {column} = {to} WHERE id = '{id}'");
        let back = change(format!("substr({column}, 1, length({column}) - 1)"));
        (change(format!("{column} || ' '")), back, said.to_string())
    };
    let links = [
        ("index", index(image.outer)),
        ("nested index", index(image.inner)),
        ("manifest", row("manifest", "the stored manifest hashes to")),
        (
            "configuration",
            row("config", "the stored configuration hashes to"),
        ),
    ];
    for (link, (change, back, said)) in links {
        sql(&e, change).await;
        let error = check().await.unwrap_err();
        assert!(error.contains(&said), "{link}: {error}");
        sql(&e, back).await;
        assert_eq!(check().await.unwrap(), image.manifest, "{link}");
    }
    // the layer for one of another image
    e.publish(&[&build_gzip(&[file("two", b"2")])], &[GZIP]);
    e.pull().await.unwrap();
    let other = sha(&build_gzip(&[file("two", b"2")]).blob);
    let layer = format!(
        "UPDATE image_layers SET layer_id = '{other}'
         WHERE image_id = '{id}' AND layer_id = '{}'",
        image.gzip
    );
    sql(&e, layer).await;
    let error = check().await.unwrap_err();
    assert!(error.contains("not those of its manifest"), "{error}");
    // (an index is written again by a new pull)
    sql(&e, index(image.inner).0).await;
    pull(&e, &image).await.unwrap();
    assert_eq!(check().await.unwrap(), image.manifest);
}
