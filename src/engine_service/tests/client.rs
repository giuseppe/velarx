// SPDX-License-Identifier: Apache-2.0
//! The blocking client of the engine.

use super::*;

/// The blocking client of the command line against the service: an
/// upload (an image, a volume), a download (a volume), documents,
/// errors as the API's, arguments too large for the message, the
/// progress of an operation that fails.
#[tokio::test]
async fn the_blocking_client_uses_the_engine() {
    use crate::client::EngineClient;
    // (the import below reads its tar through velarx-dir, which
    // `cargo test -p velarx` alone does not build)
    velarx_base::testing::built_binary("velarx-dir").expect(
        "no velarx-dir binary next to the tests: build it first (`cargo build --bins`, \
         or `make test`)",
    );
    let dir = tempfile::tempdir().unwrap();
    with_client(dir.path(), |socket| {
        let client = EngineClient::new(&socket).unwrap();
        assert!(client.list_images(false, &[]).unwrap().is_empty());
        assert!(client
            .list_containers(true, &[], false, false)
            .unwrap()
            .is_empty());
        let e = client.inspect_image("nosuch").unwrap_err();
        assert!(e.is_not_found(), "{e}");
        let system = client.system_inspect().unwrap();
        assert_eq!(system.version.version, env!("CARGO_PKG_VERSION"));
        assert!(system.host.cpus > 0 && !system.store.graph_root.is_empty());
        let usage = client.disk_usage(false).unwrap();
        assert!(usage.images.is_empty() && usage.objects.is_none());
        assert!(client.disk_usage(true).unwrap().objects.is_some());
        let report = client
            .system_check(&velarx_proto::system::CheckSpec {
                quick: true,
                ..Default::default()
            })
            .unwrap();
        assert!(report.ok(), "{report:?}");
        let collected = client.system_collect(true, true, true).unwrap();
        assert!(collected.dry_run && collected.errors.is_empty());
        let e = client
            .system_prune(false, false, false, &["bogus=1".into()])
            .unwrap_err();
        assert!(e.to_string().contains("invalid filter"), "{e}");
        let health = client.health().unwrap();
        assert!(!health.components.is_empty());

        let tar_of = |name: &str, content: &[u8]| {
            let mut b = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(content.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, name, content).unwrap();
            b.into_inner().unwrap()
        };

        // an image from a tar: the upload crosses as frames
        let rootfs = tar_of("hello", b"hello world");
        let id = client
            .import_image(
                Some("localhost/native:1"),
                &[],
                None,
                None,
                None,
                Box::new(move |w| w.write_all(&rootfs)),
            )
            .unwrap();
        let images = client.list_images(false, &[]).unwrap();
        assert_eq!(images.len(), 1);
        assert_eq!(client.inspect_image(&id).unwrap().id, images[0].id);
        client
            .tag_image("localhost/native:1", "localhost/native:2")
            .unwrap();
        client
            .untag_image("localhost/native:2", &["localhost/native:2".into()])
            .unwrap();
        assert!(client.inspect_image("localhost/native:2").is_err());
        assert!(client.inspect_image("localhost/native:1").is_ok());

        // a volume: created with labels too large for a message, filled
        // by an upload, read back by a download
        let big = "x".repeat(100_000);
        client
            .create_volume(
                &velarx_proto::workload::VolumeSpec {
                    name: "v1".into(),
                    labels: [("big".to_string(), big.clone())].into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        assert_eq!(client.inspect_volume("v1").unwrap().labels["big"], big);
        let data = tar_of("file", &vec![7u8; 3 << 20]);
        let sent = data.clone();
        client
            .import_volume("v1", Box::new(move |w| w.write_all(&sent)))
            .unwrap();
        let mut got = Vec::new();
        client
            .export_volume("v1")
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        let mut archive = tar::Archive::new(&got[..]);
        let files: Vec<_> = archive
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.path().unwrap().to_string_lossy().into_owned(), e.size())
            })
            .filter(|(p, _)| p.ends_with("file"))
            .collect();
        assert_eq!(files.len(), 1, "{files:?}");
        assert_eq!(files[0].1, 3 << 20);
        let e = client.inspect_volume("nosuch").unwrap_err();
        assert!(e.is_not_found(), "{e}");
        // a prune takes the anonymous volumes only: `v1` was named
        assert!(client.prune_volumes(&[], false).unwrap().is_empty());
        assert!(client.prune_volumes(&[], true).unwrap().is_empty());
        assert_eq!(client.list_volumes(&[]).unwrap().len(), 1);
        // a renamed one is still there, with the new name, and `all=false`
        // is the default
        client.rename_volume("v1", "v2").unwrap();
        client.rename_volume("v2", "v1").unwrap();
        assert!(client
            .prune_volumes(&["all=false".into()], true)
            .unwrap()
            .is_empty());
        // a dry run of `VolumePrune` with `all` says what each volume has,
        // and removes nothing
        let dry = tokio::runtime::Handle::current()
            .block_on(async {
                let mut conn = connect_checked(&socket).await.unwrap();
                conn.volume_prune(
                    vec![velarx_proto::engine::Filter {
                        key: "all".into(),
                        values: vec!["true".into()],
                        empty_value_only: None,
                    }],
                    true,
                )
                .await
            })
            .unwrap()
            .unwrap();
        assert_eq!(dry.removed.len(), 1, "{dry:?}");
        assert_eq!(dry.removed[0].name, "v1");
        assert!(dry.removed[0].size >= 3 << 20, "{dry:?}");
        assert_eq!(client.list_volumes(&[]).unwrap().len(), 1);
        // a prune says what the volume had: in its own entry and in the
        // space it reclaimed
        let report = client.system_prune(false, true, false, &[]).unwrap();
        assert_eq!(
            report
                .volumes
                .iter()
                .map(|v| v.name.as_str())
                .collect::<Vec<_>>(),
            ["v1"]
        );
        assert!(report.volumes[0].size >= 3 << 20, "{report:?}");
        assert_eq!(report.reclaimed, report.volumes[0].size);
        assert!(client.list_volumes(&[]).unwrap().is_empty());

        // an image prune says what the removal freed: the record and
        // the layer of the image, as `system df` sizes them (nothing
        // shares them), and nothing the second time
        let usage = client.disk_usage(false).unwrap();
        assert_eq!(usage.images.len(), 1);
        assert!(usage.images[0].size > 0);
        let pruned = client.prune_images(true, &[]).unwrap();
        assert_eq!(pruned.len(), 1, "{pruned:?}");
        assert_eq!(pruned[0].size, usage.images[0].size, "{pruned:?}");
        assert!(client.prune_images(true, &[]).unwrap().is_empty());
        assert!(client.disk_usage(false).unwrap().images.is_empty());

        // an upload that fails is the caller's error
        let e = client
            .import_volume(
                "v1",
                Box::new(|_| Err(std::io::Error::other("the file went"))),
            )
            .unwrap_err();
        assert!(
            e.to_string().contains("the file went") || e.is_not_found(),
            "{e}"
        );

        // the progress of an operation that fails: its error
        let e = client
            .pull_image_progress(
                "NOT A REFERENCE",
                &crate::client::PullOptions {
                    tls_verify: true,
                    platform: None,
                    access: &Default::default(),
                    retry: Default::default(),
                    sources: None,
                },
                &mut |_| {},
            )
            .unwrap_err();
        assert!(matches!(e, crate::client::ClientError::Api { .. }), "{e}");

        // podman's views and the secrets, typed calls
        let version = client.version_inspect().unwrap();
        assert_eq!(version.version, env!("CARGO_PKG_VERSION"));
        assert!(!client.exists(crate::client::Kind::Volume, "v1").unwrap());
        let secret = crate::client::SecretCreate {
            name: "s1".into(),
            labels: [("a".to_string(), "b".to_string())].into(),
            ..Default::default()
        };
        client.secret_create(&secret, b"hidden").unwrap();
        assert!(client.secret_exists("s1").unwrap());
        let shown = client.secret_inspect("s1", true).unwrap();
        assert_eq!(shown.data.as_deref(), Some(&b"hidden"[..]));
        assert_eq!(shown.labels["a"], "b");
        assert!(!format!("{shown:?}").contains("hidden"), "{shown:?}");
        assert_eq!(client.secret_inspect("s1", false).unwrap().data, None);
        assert_eq!(client.secret_list(&[]).unwrap().len(), 1);
        assert!(client
            .secret_list(&["name=other".into()])
            .unwrap()
            .is_empty());
        client.secret_remove("s1").unwrap();
        assert!(!client.secret_exists("s1").unwrap());
        let e = client.secret_remove("s1").unwrap_err();
        assert!(e.is_not_found(), "{e}");
    })
    .await;
}

/// `ImageMount` by the typed client: an image that is not in the store is
/// not found (nothing is pulled), and a descriptor of the writable place
/// that is not a directory is refused before the image is looked for.
#[tokio::test]
async fn an_image_mount_is_refused_for_what_it_cannot_mount() {
    use crate::client::EngineClient;
    use std::os::fd::AsFd;
    let dir = tempfile::tempdir().unwrap();
    with_client(dir.path(), |socket| {
        let client = EngineClient::new(&socket).unwrap();
        let e = client.image_mount("nosuch", None).unwrap_err();
        assert!(e.is_not_found(), "{e}");
        let file = std::fs::File::open("/dev/null").unwrap();
        let e = client
            .image_mount("nosuch", Some(file.as_fd()))
            .unwrap_err();
        assert!(e.to_string().contains("not a directory"), "{e}");
        assert!(client.list_images(false, &[]).unwrap().is_empty());
    })
    .await;
}

/// A client of another version is refused before anything runs.
#[tokio::test]
async fn the_blocking_client_refuses_an_engine_of_another_build() {
    use velarx_wire::varlink::Conn;
    let dir = tempfile::tempdir().unwrap();
    with_client(dir.path(), |socket| {
        let mut conn = Conn::connect(&socket).unwrap();
        conn.call_bare("org.velarx.Engine.GetInfo").unwrap();
        let info = conn.reply::<Value>().unwrap().parameters;
        assert_eq!(info["digest"], DIGEST);
        // a method that is not one
        conn.call_bare("org.velarx.Engine.NoSuch").unwrap();
        let e = conn.reply::<Value>().unwrap_err();
        assert!(e.to_string().contains("MethodNotFound"), "{e}");
    })
    .await;
}
