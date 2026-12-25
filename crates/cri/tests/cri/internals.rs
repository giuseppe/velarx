// SPDX-License-Identifier: Apache-2.0
//! What the frontend does with an error of the engine: only the answers that
//! mean "nothing there" are read as nothing, any other reaches the kubelet.
use crate::mock::{Fail, Mock};
use crate::runtime::{container_config, run_pod};
use futures::StreamExt;
use tonic::{Code, Request};
use velarx_cri::api::image_service_server::ImageService;
use velarx_cri::api::runtime_service_server::RuntimeService;
use velarx_cri::api::*;
use velarx_cri::service::Cri;

async fn started(cri: &Cri<Mock>) -> String {
    let pod = run_pod(cri).await;
    let id = cri
        .create_container(Request::new(CreateContainerRequest {
            pod_sandbox_id: pod,
            config: Some(container_config()),
            sandbox_config: None,
        }))
        .await
        .unwrap()
        .into_inner()
        .container_id;
    cri.start_container(Request::new(StartContainerRequest {
        container_id: id.clone(),
    }))
    .await
    .unwrap();
    id
}

fn exec_sync(id: &str) -> Request<ExecSyncRequest> {
    Request::new(ExecSyncRequest {
        container_id: id.into(),
        cmd: vec!["true".into()],
        timeout: 1,
    })
}

/// A failure of the engine that says "exec timed out" is a failure, not the
/// deadline of the call.
#[tokio::test]
async fn an_error_is_not_a_timeout_because_of_its_words() {
    let (mock, cri) = Mock::cri();
    let id = started(&cri).await;
    mock.st.lock().unwrap().exec_sync_fails =
        Some(Fail::Other("exec timed out after 1 seconds".into()));
    let e = cri.exec_sync(exec_sync(&id)).await.unwrap_err();
    assert_eq!(e.code(), Code::Internal);
}

#[tokio::test]
async fn the_deadline_of_an_exec_is_the_deadline_of_the_call() {
    let (mock, cri) = Mock::cri();
    let id = started(&cri).await;
    mock.st.lock().unwrap().exec_sync_fails = Some(Fail::Deadline);
    let e = cri.exec_sync(exec_sync(&id)).await.unwrap_err();
    assert_eq!(e.code(), Code::DeadlineExceeded);
}

fn remove(image: &str) -> Request<RemoveImageRequest> {
    Request::new(RemoveImageRequest {
        image: Some(ImageSpec {
            image: image.into(),
            ..Default::default()
        }),
    })
}

async fn pulled(cri: &Cri<Mock>) {
    cri.pull_image(Request::new(PullImageRequest {
        image: Some(ImageSpec {
            image: "alpine".into(),
            ..Default::default()
        }),
        auth: None,
        sandbox_config: None,
    }))
    .await
    .unwrap();
}

/// The engine failed to remove an image: the kubelet is told, whether or
/// not the image is still there afterwards.
#[tokio::test]
async fn a_failed_remove_of_an_image_reaches_the_kubelet() {
    let (mock, cri) = Mock::cri();
    pulled(&cri).await;
    mock.st.lock().unwrap().image_remove_fails = Some(Fail::Unavailable);
    let e = cri.remove_image(remove("alpine")).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable);
}

/// An image that is not there is removed already; asking twice, or at the
/// same time, is not an error.
#[tokio::test]
async fn removing_what_is_gone_is_a_success() {
    let (_, cri) = Mock::cri();
    pulled(&cri).await;
    cri.remove_image(remove("alpine")).await.unwrap();
    cri.remove_image(remove("alpine")).await.unwrap();
}

/// The image the engine makes infra containers with is pinned, whatever it
/// is called: the kubelet's image garbage collection leaves it.
#[tokio::test]
async fn the_infra_image_of_the_engine_is_pinned_by_what_the_engine_says() {
    let (mock, cri) = Mock::cri();
    {
        let mut s = mock.st.lock().unwrap();
        s.infra_image = "registry.example/my/pause:7".into();
        for (id, name) in [("a", "registry.example/my/pause:7"), ("b", "alpine:1")] {
            s.images.push(velarx_proto::workload::ImageRecord {
                id: id.into(),
                names: vec![name.into()],
                ..Default::default()
            });
        }
    }
    let images = cri
        .list_images(Request::new(ListImagesRequest::default()))
        .await
        .unwrap()
        .into_inner()
        .images;
    let pinned = |id: &str| images.iter().find(|i| i.id == id).unwrap().pinned;
    assert!(pinned("a"));
    assert!(!pinned("b"));
}

/// An OCI artifact of the engine is an image of the CRI: the kubelet and
/// crictl list it, ask for its status by name or digest, and remove it.
#[tokio::test]
async fn an_artifact_is_listed_inspected_and_removed_as_an_image() {
    let (mock, cri) = Mock::cri();
    let digest = format!("sha256:{}", "ab".repeat(32));
    {
        let mut s = mock.st.lock().unwrap();
        s.images.push(velarx_proto::workload::ImageRecord {
            id: "img".into(),
            names: vec!["alpine:1".into()],
            ..Default::default()
        });
        s.artifacts.push(velarx_proto::workload::ArtifactRecord {
            name: "reg.example/models/gpt:v1".into(),
            digest: digest.clone(),
            layers: vec![velarx_proto::workload::ManifestDescriptor {
                size: 99,
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    let spec = |image: &str| {
        Some(ImageSpec {
            image: image.into(),
            ..Default::default()
        })
    };
    let all = cri
        .list_images(Request::new(ListImagesRequest::default()))
        .await
        .unwrap()
        .into_inner()
        .images;
    assert_eq!(all.len(), 2);
    let canonical = format!("reg.example/models/gpt@{digest}");
    let id = "ab".repeat(32);
    for want in [
        "reg.example/models/gpt:v1",
        &digest,
        &id,
        &id[..12],
        &canonical,
    ] {
        let st = cri
            .image_status(Request::new(ImageStatusRequest {
                image: spec(want),
                verbose: true,
            }))
            .await
            .unwrap()
            .into_inner();
        let image = st.image.unwrap();
        assert_eq!((image.id.as_str(), image.size), (id.as_str(), 99));
        assert!(st.info["info"].contains(&digest));
        let listed = cri
            .list_images(Request::new(ListImagesRequest {
                filter: Some(ImageFilter { image: spec(want) }),
            }))
            .await
            .unwrap()
            .into_inner()
            .images;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);
    }
    cri.remove_image(Request::new(RemoveImageRequest {
        image: spec("reg.example/models/gpt:v1"),
    }))
    .await
    .unwrap();
    assert!(mock.st.lock().unwrap().artifacts.is_empty());
    assert_eq!(mock.st.lock().unwrap().images.len(), 1);
    // (removing what is not there is done)
    cri.remove_image(Request::new(RemoveImageRequest {
        image: spec("reg.example/models/gpt:v1"),
    }))
    .await
    .unwrap();
}

/// One manifest kept under two names is one image with both as tags: found by
/// its id, listed once, removed by a name (the other stays) or by its id
/// (every name goes).
#[tokio::test]
async fn an_artifact_of_two_names_is_one_image() {
    let (mock, cri) = Mock::cri();
    let digest = format!("sha256:{}", "ab".repeat(32));
    let id = "ab".repeat(32);
    let reset = |mock: &Mock| {
        let mut s = mock.st.lock().unwrap();
        s.artifacts.clear();
        for name in ["reg.example/m/gpt:v1", "reg.example/m/gpt:latest"] {
            s.artifacts.push(velarx_proto::workload::ArtifactRecord {
                name: name.into(),
                digest: digest.clone(),
                ..Default::default()
            });
        }
        s.artifacts.push(velarx_proto::workload::ArtifactRecord {
            name: "reg.example/m/other:v1".into(),
            digest: format!("sha256:{}", "cd".repeat(32)),
            ..Default::default()
        });
    };
    let spec = |image: &str| {
        Some(ImageSpec {
            image: image.into(),
            ..Default::default()
        })
    };
    reset(&mock);
    let all = cri
        .list_images(Request::new(ListImagesRequest::default()))
        .await
        .unwrap()
        .into_inner()
        .images;
    assert_eq!(all.len(), 2, "one image for the two names");
    assert_eq!(
        all[0].repo_tags,
        ["reg.example/m/gpt:v1", "reg.example/m/gpt:latest"]
    );
    for want in [id.as_str(), &digest, &id[..12]] {
        let st = cri
            .image_status(Request::new(ImageStatusRequest {
                image: spec(want),
                verbose: false,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(st.image.unwrap().repo_tags.len(), 2, "{want}");
    }
    let remove =
        |want: &str| cri.remove_image(Request::new(RemoveImageRequest { image: spec(want) }));
    remove("reg.example/m/gpt:v1").await.unwrap();
    let names = |mock: &Mock| -> Vec<String> {
        let s = mock.st.lock().unwrap();
        s.artifacts.iter().map(|a| a.name.clone()).collect()
    };
    assert_eq!(
        names(&mock),
        ["reg.example/m/gpt:latest", "reg.example/m/other:v1"]
    );
    // (the id: every name of the manifest, one call of the engine each)
    reset(&mock);
    mock.st.lock().unwrap().calls.clear();
    remove(&id).await.unwrap();
    assert_eq!(names(&mock), ["reg.example/m/other:v1"]);
    assert_eq!(
        mock.st.lock().unwrap().calls,
        [
            format!("artifact_remove_if reg.example/m/gpt:v1 {digest}"),
            format!("artifact_remove_if reg.example/m/gpt:latest {digest}")
        ]
    );
    // (the name with the digest of another repository is no image of ours)
    reset(&mock);
    let other_repo = format!("reg.example/other@{digest}");
    let st = cri
        .image_status(Request::new(ImageStatusRequest {
            image: spec(&other_repo),
            verbose: false,
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(st.image.is_none());
    remove(&other_repo).await.unwrap();
    assert_eq!(names(&mock).len(), 3, "nothing removed");
    let st = cri
        .image_status(Request::new(ImageStatusRequest {
            image: spec(&format!("reg.example/m/gpt@{digest}")),
            verbose: false,
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(st.image.is_some());
}

/// A pull that moves a tag between the list and the removal: the tag, which
/// is another manifest's now, stays (the garbage collection removed the id of
/// the old one).
#[tokio::test]
async fn a_tag_moved_by_a_pull_is_not_removed_with_the_old_manifest() {
    let (mock, cri) = Mock::cri();
    let (old, new) = (
        format!("sha256:{}", "ab".repeat(32)),
        format!("sha256:{}", "cd".repeat(32)),
    );
    {
        let mut s = mock.st.lock().unwrap();
        for name in ["reg.example/m/gpt:v1", "reg.example/m/gpt:latest"] {
            s.artifacts.push(velarx_proto::workload::ArtifactRecord {
                name: name.into(),
                digest: old.clone(),
                ..Default::default()
            });
        }
        s.move_after_list = Some(("reg.example/m/gpt:latest".into(), new.clone()));
    }
    cri.remove_image(Request::new(RemoveImageRequest {
        image: Some(ImageSpec {
            image: "ab".repeat(32),
            ..Default::default()
        }),
    }))
    .await
    .unwrap();
    let s = mock.st.lock().unwrap();
    assert_eq!(s.artifacts.len(), 1);
    assert_eq!(
        (s.artifacts[0].name.as_str(), s.artifacts[0].digest.as_str()),
        ("reg.example/m/gpt:latest", new.as_str())
    );
}

/// An artifact that the engine finds and its list does not have yet (a pull
/// finished between the two calls) is still an image, and not a panic.
#[tokio::test]
async fn an_artifact_the_list_misses_is_still_an_image() {
    let (mock, cri) = Mock::cri();
    {
        let mut s = mock.st.lock().unwrap();
        s.artifacts.push(velarx_proto::workload::ArtifactRecord {
            name: "reg.example/m/gpt:v1".into(),
            digest: format!("sha256:{}", "ab".repeat(32)),
            ..Default::default()
        });
        s.artifact_list_misses = true;
    }
    let spec = Some(ImageSpec {
        image: "reg.example/m/gpt:v1".into(),
        ..Default::default()
    });
    let st = cri
        .image_status(Request::new(ImageStatusRequest {
            image: spec.clone(),
            verbose: true,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.image.unwrap().repo_tags, ["reg.example/m/gpt:v1"]);
    let listed = cri
        .list_images(Request::new(ListImagesRequest {
            filter: Some(ImageFilter { image: spec }),
        }))
        .await
        .unwrap()
        .into_inner()
        .images;
    assert_eq!(listed.len(), 1);
}

/// A pull of an artifact is answered with the hex of its digest, the id the
/// kubelet finds it by in ListImages.
#[tokio::test]
async fn a_pull_of_an_artifact_answers_its_id() {
    let (mock, cri) = Mock::cri();
    mock.st.lock().unwrap().pull_answer = Some(format!("sha256:{}", "ab".repeat(32)));
    let r = cri
        .pull_image(Request::new(PullImageRequest {
            image: Some(ImageSpec {
                image: "reg.example/models/gpt:v1".into(),
                ..Default::default()
            }),
            auth: None,
            sandbox_config: None,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.image_ref, "ab".repeat(32));
}

/// The id the engine answers a pull with is the image of the pull, whether
/// or not a lookup finds it.
#[tokio::test]
async fn a_pull_answers_the_id_of_the_engine() {
    let (mock, cri) = Mock::cri();
    mock.st.lock().unwrap().pull_unlisted = true;
    let r = cri
        .pull_image(Request::new(PullImageRequest {
            image: Some(ImageSpec {
                image: "alpine".into(),
                ..Default::default()
            }),
            auth: None,
            sandbox_config: None,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.image_ref, "sha256img");
}

fn pull(image: &str) -> Request<PullImageRequest> {
    Request::new(PullImageRequest {
        image: Some(ImageSpec {
            image: image.into(),
            ..Default::default()
        }),
        auth: None,
        sandbox_config: None,
    })
}

/// Without `--lazy` an image is pulled whole and a container does not run on
/// a pull in progress, as before the option.
#[tokio::test]
async fn an_image_is_pulled_whole_without_the_option() {
    use velarx_proto::lazy::LazyPolicy;
    let (mock, cri) = Mock::cri();
    cri.pull_image(pull("alpine")).await.unwrap();
    let pod = run_pod(&cri).await;
    cri.create_container(Request::new(CreateContainerRequest {
        pod_sandbox_id: pod,
        config: Some(container_config()),
        sandbox_config: None,
    }))
    .await
    .unwrap();
    let s = mock.st.lock().unwrap();
    assert_eq!(s.pull_policies, [LazyPolicy::Full]);
    assert_eq!(s.container_creates[0].lazy, LazyPolicy::Full);
}

/// With `--lazy` the image of a pod is pulled with the policy, and its
/// containers are made to run on the pull in progress (the engine completes
/// the pull first for a container that does not say so).
#[tokio::test]
async fn the_images_of_the_pods_are_pulled_and_run_with_the_policy() {
    use velarx_proto::lazy::LazyPolicy;
    for policy in [LazyPolicy::Progressive, LazyPolicy::OnDemand] {
        let (mock, cri) = Mock::cri_with(|cri| cri.with_lazy(policy));
        cri.pull_image(pull("alpine")).await.unwrap();
        let pod = run_pod(&cri).await;
        cri.create_container(Request::new(CreateContainerRequest {
            pod_sandbox_id: pod,
            config: Some(container_config()),
            sandbox_config: None,
        }))
        .await
        .unwrap();
        let s = mock.st.lock().unwrap();
        assert_eq!(s.pull_policies, [policy]);
        assert_eq!(s.container_creates[0].lazy, policy);
    }
}

/// An image that cannot be lazy (a gzip layer, a registry without ranges)
/// is pulled whole: the kubelet pulls any image, and the option does not
/// make one fail that a pull without it takes.
#[tokio::test]
async fn an_image_that_cannot_be_lazy_is_pulled_whole() {
    use velarx_proto::lazy::LazyPolicy;
    let (mock, cri) = Mock::cri_with(|cri| cri.with_lazy(LazyPolicy::Progressive));
    mock.st.lock().unwrap().pull_not_lazy = true;
    let r = cri.pull_image(pull("alpine")).await.unwrap().into_inner();
    assert_eq!(r.image_ref, "sha256img");
    let s = mock.st.lock().unwrap();
    assert_eq!(s.pull_policies, [LazyPolicy::Progressive, LazyPolicy::Full]);
}

/// Another failure of a lazy pull is the failure of the pull: it is not
/// tried again whole.
#[tokio::test]
async fn a_lazy_pull_that_fails_is_not_tried_whole() {
    use velarx_proto::lazy::LazyPolicy;
    let (mock, cri) = Mock::cri_with(|cri| cri.with_lazy(LazyPolicy::Progressive));
    mock.st.lock().unwrap().pull_fails = Some(Fail::Unavailable);
    let e = cri.pull_image(pull("alpine")).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable);
    assert_eq!(mock.st.lock().unwrap().pull_policies.len(), 1);
}

/// A pull in progress (a lazy pull whose files are not all there) is an
/// image of the node for the kubelet: it is in the list, and it is found by
/// the name the pod gave, by the id the pull answered and by its digest,
/// with the user of its configuration.  The engine lists and inspects it
/// apart from the images of the store.
#[tokio::test]
async fn a_pull_in_progress_is_an_image_of_the_node() {
    let (mock, cri) = Mock::cri();
    mock.st.lock().unwrap().image_pulls = vec![velarx_proto::workload::ImageRecord {
        id: "c0ffee".repeat(8),
        names: vec!["registry.example/app:1".into()],
        digests: vec!["registry.example/app@sha256:abc".into()],
        digest: "sha256:abc".into(),
        size: 7,
        lazy: true,
        config: velarx_proto::workload::ImageConfigRecord {
            user: "1001".into(),
            ..Default::default()
        },
        ..Default::default()
    }];
    let listed = cri
        .list_images(Request::new(ListImagesRequest { filter: None }))
        .await
        .unwrap()
        .into_inner()
        .images;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].repo_tags, ["registry.example/app:1"]);
    let id = "c0ffee".repeat(8);
    for want in [
        "registry.example/app:1",
        id.as_str(),
        "registry.example/app@sha256:abc",
    ] {
        let image = cri
            .image_status(Request::new(ImageStatusRequest {
                image: Some(ImageSpec {
                    image: want.into(),
                    ..Default::default()
                }),
                verbose: false,
            }))
            .await
            .unwrap()
            .into_inner()
            .image
            .unwrap_or_else(|| panic!("{want} is not found"));
        assert_eq!(image.id, id);
        assert_eq!(image.uid.map(|u| u.value), Some(1001));
    }
    let other = cri
        .image_status(Request::new(ImageStatusRequest {
            image: Some(ImageSpec {
                image: "registry.example/app:2".into(),
                ..Default::default()
            }),
            verbose: false,
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(other.image.is_none());
    // it is removed by the digest of its manifest: an image of the store
    // may have its id, and a newer pull its tag
    mock.st
        .lock()
        .unwrap()
        .images
        .push(velarx_proto::workload::ImageRecord {
            id: id.clone(),
            names: vec!["registry.example/app:gzip".into()],
            ..Default::default()
        });
    cri.remove_image(Request::new(RemoveImageRequest {
        image: Some(ImageSpec {
            image: "registry.example/app:1".into(),
            ..Default::default()
        }),
    }))
    .await
    .unwrap();
    let s = mock.st.lock().unwrap();
    assert_eq!(s.image_removes, ["sha256:abc"]);
    assert!(s.image_pulls.is_empty());
    assert_eq!(s.images.len(), 1);
}

/// An id in full removes every image of that configuration: the image of
/// the store and the pull in progress that has the id too.
#[tokio::test]
async fn an_id_removes_the_image_of_the_store_and_the_pull_that_has_it() {
    let (mock, cri) = Mock::cri();
    let id = "c0ffee".repeat(8);
    let image = |tag: &str, digest: &str, lazy| velarx_proto::workload::ImageRecord {
        id: id.clone(),
        names: vec![format!("registry.example/app:{tag}")],
        digest: digest.into(),
        lazy,
        ..Default::default()
    };
    {
        let mut s = mock.st.lock().unwrap();
        s.images = vec![image("gzip", "sha256:aaa", false)];
        s.image_pulls = vec![image("chunked", "sha256:abc", true)];
        s.failed_pulls = vec![image("failed", "sha256:fff", true)];
    }
    let remove = |want: &str| {
        Request::new(RemoveImageRequest {
            image: Some(ImageSpec {
                image: want.into(),
                ..Default::default()
            }),
        })
    };
    cri.remove_image(remove(&id)).await.unwrap();
    {
        let mut s = mock.st.lock().unwrap();
        assert_eq!(s.image_removes, [id.as_str(), "sha256:abc", "sha256:fff"]);
        assert!(s.images.is_empty() && s.image_pulls.is_empty() && s.failed_pulls.is_empty());
        // a name removes the image it names alone
        s.images = vec![image("gzip", "sha256:aaa", false)];
        s.image_pulls = vec![image("chunked", "sha256:abc", true)];
        s.image_removes.clear();
    }
    cri.remove_image(remove("registry.example/app:chunked"))
        .await
        .unwrap();
    let s = mock.st.lock().unwrap();
    assert_eq!(s.image_removes, ["sha256:abc"]);
    assert_eq!(s.images.len(), 1);
}

/// A short name names the pull in progress of the first of its full names
/// that a pull has, as the engine pulls it.
#[tokio::test]
async fn a_short_name_names_a_pull_in_progress() {
    let (mock, cri) = Mock::cri();
    {
        let mut s = mock.st.lock().unwrap();
        s.images.clear();
        s.image_resolves = vec![
            (
                "team/app:1".into(),
                vec![
                    "registry.example/team/app:1".into(),
                    "docker.io/team/app:1".into(),
                ],
            ),
            // (a name that could be the start of an id)
            ("cafe".into(), vec!["registry.example/cafe:latest".into()]),
        ];
        let pull = |id: &str, name: &str, digest: &str| velarx_proto::workload::ImageRecord {
            id: id.into(),
            names: vec![name.into()],
            digest: digest.into(),
            lazy: true,
            ..Default::default()
        };
        s.image_pulls = vec![
            pull(&"c0ffee".repeat(8), "docker.io/team/app:1", "sha256:abc"),
            pull(
                &"01234567".repeat(8),
                "registry.example/cafe:latest",
                "sha256:def",
            ),
        ];
    }
    let asked = |name: &str| {
        Request::new(ImageStatusRequest {
            image: Some(ImageSpec {
                image: name.into(),
                ..Default::default()
            }),
            verbose: false,
        })
    };
    let found = cri.image_status(asked("team/app:1")).await.unwrap();
    assert_eq!(found.into_inner().image.unwrap().id, "c0ffee".repeat(8));
    let other = cri.image_status(asked("team/app:2")).await.unwrap();
    assert!(other.into_inner().image.is_none());
    let hex = cri.image_status(asked("cafe")).await.unwrap();
    assert_eq!(hex.into_inner().image.unwrap().id, "01234567".repeat(8));
    // the name wins over a pull whose id it starts
    let named = mock.st.lock().unwrap().image_pulls.pop().unwrap();
    let other = velarx_proto::workload::ImageRecord {
        id: format!("cafe{}", "0".repeat(60)),
        names: vec!["registry.example/other:1".into()],
        ..named.clone()
    };
    mock.st.lock().unwrap().image_pulls = vec![other, named.clone()];
    let hex = cri.image_status(asked("cafe")).await.unwrap();
    assert_eq!(hex.into_inner().image.unwrap().id, named.id);
    // an image of the store and a newer pull with the name, both of ids
    // that start with it: the newer
    let (old, new) = (
        format!("cafe1{}", "0".repeat(59)),
        format!("cafe2{}", "0".repeat(59)),
    );
    {
        let mut s = mock.st.lock().unwrap();
        s.images = vec![velarx_proto::workload::ImageRecord {
            id: old,
            stored_ns: 5,
            lazy: false,
            ..named.clone()
        }];
        s.image_pulls = vec![velarx_proto::workload::ImageRecord {
            id: new.clone(),
            stored_ns: 9,
            ..named.clone()
        }];
    }
    let hex = cri.image_status(asked("cafe")).await.unwrap();
    assert_eq!(hex.into_inner().image.unwrap().id, new);
    // an image of the store with the name, and pulls of other names whose
    // ids start with it too: the store's, by its name
    let unnamed = |id: &str| velarx_proto::workload::ImageRecord {
        id: id.into(),
        names: vec!["registry.example/other:1".into()],
        ..named.clone()
    };
    let others = [
        format!("cafe3{}", "0".repeat(59)),
        format!("cafe4{}", "0".repeat(59)),
    ];
    mock.st.lock().unwrap().image_pulls = others.iter().map(|id| unnamed(id)).collect();
    let stored = format!("cafe1{}", "0".repeat(59));
    let hex = cri.image_status(asked("cafe")).await.unwrap();
    assert_eq!(hex.into_inner().image.unwrap().id, stored);
    // also by a name the store has its own rules for (`localhost/`), which
    // no full name of the short one is
    mock.st.lock().unwrap().images[0].names = vec!["localhost/cafe:latest".into()];
    let hex = cri.image_status(asked("cafe")).await.unwrap();
    assert_eq!(hex.into_inner().image.unwrap().id, stored);
    // and a newer pull whose id it starts is not the image of that name
    mock.st.lock().unwrap().image_pulls = vec![velarx_proto::workload::ImageRecord {
        stored_ns: 99,
        ..unnamed(&others[0])
    }];
    let hex = cri.image_status(asked("cafe")).await.unwrap();
    assert_eq!(hex.into_inner().image.unwrap().id, stored);
    // an alias with a tag of its own (`cafe:latest` is no name of it): the
    // image of the store has the name, and is newer than the pull of it
    {
        let mut s = mock.st.lock().unwrap();
        s.image_resolves = vec![("cafe".into(), vec!["registry.example/app:1".into()])];
        s.images[0].names = vec!["registry.example/app:1".into()];
        s.images[0].stored_ns = 99;
        s.image_pulls = vec![velarx_proto::workload::ImageRecord {
            id: "01234567".repeat(8),
            names: vec!["registry.example/app:1".into()],
            stored_ns: 5,
            ..named.clone()
        }];
    }
    let hex = cri.image_status(asked("cafe")).await.unwrap();
    assert_eq!(hex.into_inner().image.unwrap().id, stored);
}

/// The start of the ids of an image of the store and of a pull in progress
/// names neither: nothing is removed.
#[tokio::test]
async fn the_start_of_the_ids_of_an_image_and_a_pull_names_neither() {
    let (mock, cri) = Mock::cri();
    let image = |id: &str, stored_ns, lazy| velarx_proto::workload::ImageRecord {
        id: id.into(),
        digest: format!("sha256:{id}"),
        stored_ns,
        lazy,
        ..Default::default()
    };
    {
        let mut s = mock.st.lock().unwrap();
        s.images = vec![image("abc1", 5, false)];
        s.image_pulls = vec![image("abc2", 9, true)];
    }
    let spec = |id: &str| {
        Some(ImageSpec {
            image: id.into(),
            ..Default::default()
        })
    };
    let refused = cri
        .remove_image(Request::new(RemoveImageRequest { image: spec("abc") }))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert!(mock.st.lock().unwrap().image_removes.is_empty());
    // nor when it starts the ids of several pulls
    mock.st
        .lock()
        .unwrap()
        .image_pulls
        .push(image("abc3", 11, true));
    let refused = cri
        .remove_image(Request::new(RemoveImageRequest { image: spec("abc") }))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert!(mock.st.lock().unwrap().image_removes.is_empty());
    let found = cri
        .image_status(Request::new(ImageStatusRequest {
            image: spec("abc2"),
            verbose: false,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(found.image.unwrap().id, "abc2");
}

/// A pull that failed is no image of the node, and RemoveImage removes it
/// by the id the kubelet has of it.
#[tokio::test]
async fn a_pull_that_failed_is_no_image_and_is_removed() {
    let (mock, cri) = Mock::cri();
    let id = "c0ffee".repeat(8);
    {
        let mut s = mock.st.lock().unwrap();
        s.images.clear();
        s.failed_pulls = vec![velarx_proto::workload::ImageRecord {
            id: id.clone(),
            names: vec!["registry.example/app:1".into()],
            digest: "sha256:abc".into(),
            lazy: true,
            ..Default::default()
        }];
    }
    let spec = || {
        Some(ImageSpec {
            image: id.clone(),
            ..Default::default()
        })
    };
    let found = cri
        .image_status(Request::new(ImageStatusRequest {
            image: spec(),
            verbose: false,
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(found.image.is_none());
    cri.remove_image(Request::new(RemoveImageRequest { image: spec() }))
        .await
        .unwrap();
    let s = mock.st.lock().unwrap();
    assert_eq!(s.image_removes, ["sha256:abc"]);
    assert!(s.failed_pulls.is_empty());
}

/// A tag that an image of the store has and a pull started since has too
/// names the pull, as the engine makes a container of that tag on the pull;
/// an older pull does not take the name from the image of the store.
#[tokio::test]
async fn a_tag_names_the_newer_of_the_image_of_the_store_and_the_pull() {
    let (mock, cri) = Mock::cri();
    let image = |id: &str, stored_ns, lazy| velarx_proto::workload::ImageRecord {
        id: id.into(),
        names: vec!["registry.example/app:1".into()],
        stored_ns,
        lazy,
        ..Default::default()
    };
    let asked = || {
        Request::new(ImageStatusRequest {
            image: Some(ImageSpec {
                image: "registry.example/app:1".into(),
                ..Default::default()
            }),
            verbose: false,
        })
    };
    mock.st.lock().unwrap().images = vec![image("aaa", 5, false)];
    for (started, id) in [(9, "bbb"), (2, "aaa")] {
        mock.st.lock().unwrap().image_pulls = vec![image("bbb", started, true)];
        let found = cri.image_status(asked()).await.unwrap().into_inner();
        assert_eq!(found.image.unwrap().id, id, "a pull started at {started}");
    }
}

/// The status of a container that runs on a pull in progress names its
/// image: the name and the reference by digest of the pull, which the
/// engine does not inspect.
#[tokio::test]
async fn the_status_of_a_container_on_a_pull_in_progress_names_its_image() {
    let (mock, cri) = Mock::cri();
    let id = started(&cri).await;
    {
        let mut s = mock.st.lock().unwrap();
        s.images.clear();
        s.containers[0].image_id = "c0ffee".repeat(8);
        s.image_pulls = vec![velarx_proto::workload::ImageRecord {
            id: "c0ffee".repeat(8),
            names: vec!["registry.example/app:1".into()],
            digests: vec!["registry.example/app@sha256:abc".into()],
            lazy: true,
            ..Default::default()
        }];
    }
    let cs = cri
        .container_status(status(&id))
        .await
        .unwrap()
        .into_inner()
        .status
        .unwrap();
    assert_eq!(cs.image.unwrap().image, "registry.example/app:1");
    assert_eq!(cs.image_ref, "registry.example/app@sha256:abc");
}

/// The status of a container names the image of the manifest it was made
/// on, not a pull started since that has the same configuration.
#[tokio::test]
async fn the_status_of_a_container_names_the_image_of_its_manifest() {
    let (mock, cri) = Mock::cri();
    let id = started(&cri).await;
    {
        let image =
            |tag: &str, digest: &str, stored_ns, lazy| velarx_proto::workload::ImageRecord {
                id: "c0ffee".repeat(8),
                names: vec![format!("registry.example/app:{tag}")],
                digests: vec![format!("registry.example/app@{digest}")],
                digest: digest.into(),
                stored_ns,
                lazy,
                ..Default::default()
            };
        let mut s = mock.st.lock().unwrap();
        s.containers[0].image_id = "c0ffee".repeat(8);
        s.containers[0].image_digest = "sha256:abc".into();
        s.images = vec![image("gzip", "sha256:abc", 5, false)];
        s.image_pulls = vec![image("chunked", "sha256:def", 9, true)];
    }
    let cs = cri
        .container_status(status(&id))
        .await
        .unwrap()
        .into_inner()
        .status
        .unwrap();
    assert_eq!(cs.image.unwrap().image, "registry.example/app:gzip");
    assert_eq!(cs.image_ref, "registry.example/app@sha256:abc");
}

/// A pull in progress whose id an image of the store has too (the same
/// configuration under another manifest) is listed with its own names.
#[tokio::test]
async fn a_pull_in_progress_is_listed_beside_an_image_of_its_id() {
    let (mock, cri) = Mock::cri();
    let image = |name: &str, lazy| velarx_proto::workload::ImageRecord {
        id: "c0ffee".repeat(8),
        names: vec![name.into()],
        lazy,
        ..Default::default()
    };
    {
        let mut s = mock.st.lock().unwrap();
        s.images = vec![image("registry.example/app:gzip", false)];
        s.image_pulls = vec![
            image("registry.example/app:1", true),
            // (completed between the two lists)
            image("registry.example/app:gzip", true),
        ];
    }
    let mut tags: Vec<String> = cri
        .list_images(Request::new(ListImagesRequest { filter: None }))
        .await
        .unwrap()
        .into_inner()
        .images
        .into_iter()
        .flat_map(|i| i.repo_tags)
        .collect();
    tags.sort();
    assert_eq!(
        tags,
        ["registry.example/app:1", "registry.example/app:gzip"]
    );
}

fn status(id: &str) -> Request<ContainerStatusRequest> {
    Request::new(ContainerStatusRequest {
        container_id: id.into(),
        verbose: false,
    })
}

fn verbose(id: &str) -> Request<ContainerStatusRequest> {
    Request::new(ContainerStatusRequest {
        container_id: id.into(),
        verbose: true,
    })
}

/// The user of a status is the one in the record of the engine: the OCI
/// specification is not fetched for it (it is only for the verbose
/// status), so a specification that cannot be read does not fail it.
#[tokio::test]
async fn the_user_of_a_status_comes_from_the_record_not_from_the_specification() {
    let (mock, cri) = Mock::cri();
    let id = started(&cri).await;
    mock.st.lock().unwrap().spec_fails = Some(Fail::Unavailable);
    let user = cri
        .container_status(status(&id))
        .await
        .unwrap()
        .into_inner()
        .status
        .unwrap()
        .user
        .unwrap()
        .linux
        .unwrap();
    assert_eq!((user.uid, user.gid), (1000, 100));
    assert_eq!(user.supplemental_groups, [100, 10]);
}

/// A record with no user (a container made before its specification) has
/// none in its status.
#[tokio::test]
async fn a_record_without_a_user_has_none_in_its_status() {
    let (mock, cri) = Mock::cri();
    let id = started(&cri).await;
    mock.st.lock().unwrap().containers[0].process.resolved_user = None;
    let s = cri
        .container_status(status(&id))
        .await
        .unwrap()
        .into_inner()
        .status
        .unwrap();
    assert!(s.user.is_none());
}

#[tokio::test]
async fn container_status_fails_when_the_engine_does() {
    let (mock, cri) = Mock::cri();
    let id = started(&cri).await;
    mock.st.lock().unwrap().spec_fails = Some(Fail::Unavailable);
    let e = cri.container_status(verbose(&id)).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable);
}

/// A container that is not created yet has no configuration and no user:
/// its status is still told.
#[tokio::test]
async fn container_status_of_a_container_without_a_configuration() {
    let (mock, cri) = Mock::cri();
    let id = started(&cri).await;
    mock.st.lock().unwrap().spec_fails = Some(Fail::Precondition);
    let s = cri
        .container_status(verbose(&id))
        .await
        .unwrap()
        .into_inner()
        .status
        .unwrap();
    assert_eq!(s.id, id);
}

/// The engine cannot tell what a pod is when its event comes: the stream
/// ends with the error, the kubelet asks again, and no event is lost in
/// silence.
#[tokio::test]
async fn an_event_of_a_pod_the_engine_cannot_read_ends_the_stream_with_an_error() {
    let (mock, cri) = Mock::cri();
    {
        let mut s = mock.st.lock().unwrap();
        s.hold_events = true;
        s.pod_inspect_fails = Some(Fail::Unavailable);
    }
    let mut s = cri
        .get_container_events(Request::new(GetEventsRequest {}))
        .await
        .unwrap()
        .into_inner();
    let held = mock.st.lock().unwrap().events_held.take().unwrap();
    held.send(
        velarx_cri::engine::EngineEvent {
            object: "pod".into(),
            container_id: "pod9".into(),
            name: String::new(),
            pod_id: String::new(),
            action: "create".into(),
            time_ns: 1,
            attributes: Default::default(),
        }
        .into(),
    )
    .await
    .unwrap();
    let first = tokio::time::timeout(std::time::Duration::from_secs(10), s.next())
        .await
        .expect("the relay answered");
    assert_eq!(first.unwrap().unwrap_err().code(), Code::Unavailable);
}

fn broken_labels(meta: Option<&str>, kind: &str) -> std::collections::BTreeMap<String, String> {
    let mut labels: std::collections::BTreeMap<String, String> =
        [(velarx_cri::meta::KIND.to_string(), kind.to_string())].into();
    if let Some(m) = meta {
        labels.insert(velarx_cri::meta::META.into(), m.into());
    }
    labels
}

/// The metadata of a sandbox that cannot be read is an error of the call,
/// not a sandbox with no name, namespace and uid.
#[tokio::test]
async fn a_sandbox_with_broken_metadata_fails_the_call() {
    for meta in [Some("{not json"), Some("{\"attempt\": \"x\"}"), None] {
        let (mock, cri) = Mock::cri();
        mock.st
            .lock()
            .unwrap()
            .pods
            .push(velarx_proto::workload::PodRecord {
                id: "pod9".into(),
                spec: velarx_proto::pod::PodSpec {
                    labels: broken_labels(meta, "sandbox"),
                    ..Default::default()
                },
                ..Default::default()
            });
        let e = cri
            .list_pod_sandbox(Request::new(ListPodSandboxRequest::default()))
            .await
            .unwrap_err();
        assert_eq!(e.code(), Code::Internal, "{meta:?}");
        let e = cri
            .pod_sandbox_status(Request::new(PodSandboxStatusRequest {
                pod_sandbox_id: "pod9".into(),
                verbose: false,
            }))
            .await
            .unwrap_err();
        assert_eq!(e.code(), Code::Internal, "{meta:?}");
    }
}

#[tokio::test]
async fn a_container_with_broken_metadata_fails_the_call() {
    for meta in [Some("{not json"), None] {
        let (mock, cri) = Mock::cri();
        mock.st
            .lock()
            .unwrap()
            .containers
            .push(velarx_proto::workload::ContainerRecord {
                id: "ctr9".into(),
                labels: broken_labels(meta, "container"),
                ..Default::default()
            });
        let e = cri
            .list_containers(Request::new(ListContainersRequest::default()))
            .await
            .unwrap_err();
        assert_eq!(e.code(), Code::Internal, "{meta:?}");
        let e = cri.container_status(status("ctr9")).await.unwrap_err();
        assert_eq!(e.code(), Code::Internal, "{meta:?}");
    }
}

/// An object of the engine that the CRI did not make has no metadata and is
/// not listed, not an error.
#[tokio::test]
async fn an_object_of_another_maker_is_left_out() {
    let (mock, cri) = Mock::cri();
    mock.add_foreign_pod("foreign");
    let l = cri
        .list_pod_sandbox(Request::new(ListPodSandboxRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert!(l.items.is_empty());
}
