// SPDX-License-Identifier: Apache-2.0
//! The chain of trust, link by link: what is changed at one link is refused
//! there, whoever reads it next.

use crate::common::*;
use crate::signing_tests::{signer, Dirs};
use velarx_core::services::{CommitOptions, PushOptions};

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
