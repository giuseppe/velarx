// SPDX-License-Identifier: Apache-2.0
//! The creation of a container with the plugins of NRI: what they are shown,
//! what they answer, and what becomes of a creation that fails.

#![allow(
    clippy::result_large_err,
    reason = "tonic::Status is the error of every call of the CRI"
)]

use std::sync::Arc;
use std::time::Duration;

use super::mock::{Fail, Mock};
use super::nri_plugin::{connect, cri_with_nri, MockPlugin};
use super::runtime::{container_config, run_pod, sandbox_config};
use prost::Message;
use tonic::Request;
use velarx_cri::api::runtime_service_server::RuntimeService;
use velarx_cri::api::*;
use velarx_cri::service::Cri;
use velarx_nri_proto as p;
use velarx_nri_proto::Event;
use velarx_ttrpc::Code;

const CREATE: [Event; 1] = [Event::CreateContainer];
/// What a plugin subscribes to to hear a creation fail.
const CREATE_AND_GONE: [Event; 3] = [
    Event::CreateContainer,
    Event::StopContainer,
    Event::RemoveContainer,
];

async fn create(cri: &Cri<Mock>, pod: &str) -> Result<String, tonic::Status> {
    create_attempt(cri, pod, 0).await
}

async fn create_attempt(cri: &Cri<Mock>, pod: &str, attempt: u32) -> Result<String, tonic::Status> {
    let mut config = container_config();
    config.metadata.as_mut().unwrap().attempt = attempt;
    cri.create_container(Request::new(CreateContainerRequest {
        pod_sandbox_id: pod.into(),
        config: Some(config),
        sandbox_config: Some(sandbox_config()),
    }))
    .await
    .map(|r| r.into_inner().container_id)
}

/// A plugin that answers the creation with `adjust` and `update`.
fn answers(m: &MockPlugin, adjust: p::ContainerAdjustment, update: Vec<p::ContainerUpdate>) {
    m.on("CreateContainer", move |_| {
        Ok(p::CreateContainerResponse {
            adjust: Some(adjust.clone()),
            update: update.clone(),
            evict: vec![],
        }
        .encode_to_vec())
    });
}

fn env(k: &str, v: &str) -> p::ContainerAdjustment {
    p::ContainerAdjustment {
        env: vec![p::KeyValue {
            key: k.into(),
            value: v.into(),
        }],
        ..Default::default()
    }
}

fn annotation(k: &str, v: &str) -> p::ContainerAdjustment {
    p::ContainerAdjustment {
        annotations: [(k.to_string(), v.to_string())].into(),
        ..Default::default()
    }
}

fn names(m: &MockPlugin) -> Vec<String> {
    m.methods()
        .into_iter()
        .filter(|n| {
            matches!(
                n.as_str(),
                "CreateContainer" | "StopContainer" | "RemoveContainer" | "PostCreateContainer"
            )
        })
        .collect()
}

#[tokio::test]
async fn the_plugins_see_the_container_the_engine_would_make_with_the_id_it_gets() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&[
        Event::CreateContainer,
        Event::PostCreateContainer,
    ]));
    connect(&a, &m, "10", "watcher").await.0.unwrap();
    let pod = run_pod(&cri).await;
    let id = create(&cri, &pod).await.unwrap();
    let seen = &m.requests::<p::CreateContainerRequest>("CreateContainer")[0];
    let c = seen.container.as_ref().unwrap();
    assert_eq!(c.id, id);
    assert_eq!(id.len(), 64);
    assert_eq!(c.pod_sandbox_id, pod);
    assert_eq!(c.name, "main");
    assert_eq!(c.args, ["sleep", "600"]);
    assert_eq!(c.env, ["PATH=/usr/bin"]);
    assert_eq!(c.labels["l"], "1");
    assert_eq!(seen.pod.as_ref().unwrap().id, pod);
    assert_eq!(c.state, p::ContainerState::ContainerCreated as i32);
    // the engine was asked for it by that id, once for the preview and once
    // for the container
    let s = mock.st.lock().unwrap();
    assert_eq!(s.previews.len(), 1);
    assert_eq!(s.previews[0].id.as_deref(), Some(id.as_str()));
    assert_eq!(s.container_creates[0].id.as_deref(), Some(id.as_str()));
    // nobody changed anything: the engine is not told of an adjustment
    assert!(s.container_creates[0].nri.is_none());
    drop(s);
    assert_eq!(names(&m), ["CreateContainer", "PostCreateContainer"]);
}

#[tokio::test]
async fn the_answers_of_the_plugins_go_to_the_engine_with_the_draft_of_the_preview() {
    let (mock, cri, a) = cri_with_nri();
    let first = Arc::new(MockPlugin::new(&CREATE));
    let second = Arc::new(MockPlugin::new(&CREATE));
    let quiet = Arc::new(MockPlugin::new(&CREATE));
    connect(&a, &second, "20", "second").await.0.unwrap();
    connect(&a, &first, "10", "first").await.0.unwrap();
    connect(&a, &quiet, "30", "quiet").await.0.unwrap();
    answers(&first, env("FIRST", "1"), vec![]);
    answers(&second, annotation("k", "v"), vec![]);
    let pod = run_pod(&cri).await;
    create(&cri, &pod).await.unwrap();
    let s = mock.st.lock().unwrap();
    let nri = s.container_creates[0].nri.as_ref().unwrap();
    assert_eq!(nri.draft, "draft");
    let who: Vec<&str> = nri.answers.iter().map(|a| a.plugin.as_str()).collect();
    // (in the order they were asked, the one that changed nothing left out)
    assert_eq!(who, ["10-first", "20-second"]);
    assert_eq!(nri.answers[0].adjustment.env.len(), 1);
}

#[tokio::test]
async fn a_plugin_is_shown_the_container_as_the_ones_before_changed_it() {
    let (_, cri, a) = cri_with_nri();
    let first = Arc::new(MockPlugin::new(&CREATE));
    let second = Arc::new(MockPlugin::new(&CREATE));
    connect(&a, &first, "10", "first").await.0.unwrap();
    connect(&a, &second, "20", "second").await.0.unwrap();
    answers(&first, env("FIRST", "1"), vec![]);
    let pod = run_pod(&cri).await;
    create(&cri, &pod).await.unwrap();
    let first_saw = &first.requests::<p::CreateContainerRequest>("CreateContainer")[0];
    let second_saw = &second.requests::<p::CreateContainerRequest>("CreateContainer")[0];
    assert_eq!(first_saw.container.as_ref().unwrap().env, ["PATH=/usr/bin"]);
    assert_eq!(
        second_saw.container.as_ref().unwrap().env,
        ["PATH=/usr/bin", "FIRST=1"]
    );
}

#[tokio::test]
async fn two_plugins_that_set_one_field_fail_the_creation_and_nothing_is_made() {
    let (mock, cri, a) = cri_with_nri();
    let first = Arc::new(MockPlugin::new(&CREATE_AND_GONE));
    let second = Arc::new(MockPlugin::new(&CREATE));
    connect(&a, &first, "10", "first").await.0.unwrap();
    connect(&a, &second, "20", "second").await.0.unwrap();
    answers(&first, annotation("k", "1"), vec![]);
    answers(&second, annotation("k", "2"), vec![]);
    let pod = run_pod(&cri).await;
    let e = create(&cri, &pod).await.unwrap_err();
    assert!(e.message().contains("both tried to set"), "{e}");
    assert!(mock.st.lock().unwrap().container_creates.is_empty());
    assert!(mock.st.lock().unwrap().containers.is_empty());
    // they are told it is gone
    assert_eq!(
        names(&first),
        ["CreateContainer", "StopContainer", "RemoveContainer"]
    );
}

#[tokio::test]
async fn a_plugin_that_fails_the_creation_leaves_nothing_and_the_retry_works() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&[
        Event::CreateContainer,
        Event::StartContainer,
        Event::StopContainer,
        Event::RemoveContainer,
    ]));
    connect(&a, &m, "00", "fails-once").await.0.unwrap();
    let first = std::sync::atomic::AtomicBool::new(true);
    m.on("CreateContainer", move |_| {
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            Err(velarx_ttrpc::Status::new(Code::Internal, "induced failure"))
        } else {
            Ok(p::CreateContainerResponse::default().encode_to_vec())
        }
    });
    let pod = run_pod(&cri).await;
    let e = create(&cri, &pod).await.unwrap_err();
    assert!(e.message().contains("induced failure"), "{e}");
    assert!(mock.st.lock().unwrap().containers.is_empty());
    assert!(!m.methods().contains(&"StartContainer".to_string()));
    create(&cri, &pod).await.unwrap();
    assert_eq!(mock.st.lock().unwrap().containers.len(), 1);
}

#[tokio::test]
async fn a_validator_that_rejects_fails_the_creation() {
    let (mock, cri, a) = cri_with_nri();
    let v = Arc::new(MockPlugin::new(&[Event::ValidateContainerAdjustment]));
    let setter = Arc::new(MockPlugin::new(&CREATE));
    connect(&a, &v, "50", "validator").await.0.unwrap();
    connect(&a, &setter, "10", "setter").await.0.unwrap();
    answers(&setter, env("A", "1"), vec![]);
    v.on("ValidateContainerAdjustment", |_| {
        Ok(p::ValidateContainerAdjustmentResponse {
            reject: true,
            reason: "no new variables".into(),
        }
        .encode_to_vec())
    });
    let pod = run_pod(&cri).await;
    let e = create(&cri, &pod).await.unwrap_err();
    assert!(e.message().contains("no new variables"), "{e}");
    assert!(mock.st.lock().unwrap().container_creates.is_empty());
    // (what the validator was shown: the adjustment, who owns it, who was asked)
    let seen =
        &v.requests::<p::ValidateContainerAdjustmentRequest>("ValidateContainerAdjustment")[0];
    assert_eq!(seen.adjust.as_ref().unwrap().env[0].key, "A");
    assert_eq!(seen.plugins[0].name, "setter");
    let owners = &seen.owners.as_ref().unwrap().owners;
    assert_eq!(owners.len(), 1);
    assert_eq!(
        owners.values().next().unwrap().compound[&velarx_nri_core::Field::Env.number()].owners["A"],
        "10-setter"
    );
    // (the container it saw is the one before the plugins changed it)
    assert_eq!(seen.container.as_ref().unwrap().env, ["PATH=/usr/bin"]);
}

#[tokio::test]
async fn a_required_plugin_that_is_not_connected_fails_the_creation() {
    let mock = Arc::new(Mock::default());
    let a = velarx_cri::nri::Adaptation::new(
        velarx_cri::nri::Config {
            plugin_config_dir: "/nonexistent".into(),
            required_plugins: vec!["10-must".into()],
            ..Default::default()
        },
        Arc::new(velarx_cri::nri::host::EngineHost {
            engine: mock.clone(),
        }),
    );
    let cri = Cri::new(
        mock.clone(),
        Arc::new(velarx_cri::stream::Sessions::default()),
        "127.0.0.1:1".into(),
    )
    .with_settings(crate::mock::settings())
    .with_nri(a.clone());
    let pod = run_pod(&cri).await;
    let e = create(&cri, &pod).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::FailedPrecondition);
    assert!(e.message().contains("10-must"), "{e}");
    let m = Arc::new(MockPlugin::new(&[]));
    connect(&a, &m, "10", "must").await.0.unwrap();
    create(&cri, &pod).await.unwrap();
}

#[tokio::test]
async fn what_the_engine_refuses_of_the_adjustment_fails_the_creation_as_invalid() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CREATE_AND_GONE));
    connect(&a, &m, "10", "bold").await.0.unwrap();
    answers(&m, annotation("run.oci.keep_original_groups", "1"), vec![]);
    mock.st.lock().unwrap().create_fails = Some(Fail::Invalid(
        "NRI plugin 10-bold: annotations of run.oci. cannot be adjusted".into(),
    ));
    let pod = run_pod(&cri).await;
    let e = create(&cri, &pod).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::InvalidArgument);
    assert!(e.message().contains("10-bold"), "{e}");
    assert_eq!(
        names(&m),
        ["CreateContainer", "StopContainer", "RemoveContainer"]
    );
}

#[tokio::test]
async fn a_configuration_that_changed_is_asked_again_once() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CREATE_AND_GONE));
    connect(&a, &m, "10", "setter").await.0.unwrap();
    answers(&m, env("A", "1"), vec![]);
    mock.st.lock().unwrap().changed = 1;
    let pod = run_pod(&cri).await;
    let id = create(&cri, &pod).await.unwrap();
    assert_eq!(mock.st.lock().unwrap().previews.len(), 2);
    // (the plugins were told the first container is gone, and asked again
    // for another)
    let asked = m.requests::<p::CreateContainerRequest>("CreateContainer");
    assert_eq!(asked.len(), 2);
    assert_ne!(asked[0].container.as_ref().unwrap().id, id);
    assert_eq!(asked[1].container.as_ref().unwrap().id, id);
    assert!(m.methods().contains(&"RemoveContainer".to_string()));

    // twice is an error, with the code that says to ask again
    mock.st.lock().unwrap().changed = 2;
    let e = create(&cri, &pod).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::Aborted);
}

#[tokio::test]
async fn without_a_plugin_that_asks_the_container_is_made_as_ever() {
    let (mock, cri, a) = cri_with_nri();
    let pod = run_pod(&cri).await;
    create(&cri, &pod).await.unwrap();
    // (a plugin that asks nothing of the creation)
    let m = Arc::new(MockPlugin::new(&[Event::RunPodSandbox]));
    connect(&a, &m, "10", "other").await.0.unwrap();
    create(&cri, &pod).await.unwrap();
    let s = mock.st.lock().unwrap();
    assert!(s.previews.is_empty());
    assert!(s
        .container_creates
        .iter()
        .all(|c| c.id.is_none() && c.nri.is_none()));
}

#[tokio::test(start_paused = true)]
async fn the_container_does_not_exist_while_the_plugins_are_asked() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CREATE));
    connect(&a, &m, "10", "slow").await.0.unwrap();
    m.delay("CreateContainer", Duration::from_millis(1500));
    let pod = run_pod(&cri).await;
    let creating = tokio::spawn({
        let (cri, pod) = (cri.clone(), pod.clone());
        async move { create(&cri, &pod).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(m.methods().contains(&"CreateContainer".to_string()));
    assert!(mock.st.lock().unwrap().containers.is_empty());
    let listed = cri
        .list_containers(Request::new(ListContainersRequest { filter: None }))
        .await
        .unwrap()
        .into_inner()
        .containers;
    assert!(listed.is_empty());
    let id = creating.await.unwrap().unwrap();
    assert_eq!(mock.st.lock().unwrap().containers[0].id, id);
}

#[tokio::test]
async fn what_the_plugins_ask_of_other_containers_is_done_after_the_creation() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CREATE));
    connect(&a, &m, "10", "balancer").await.0.unwrap();
    let pod = run_pod(&cri).await;
    let other = create(&cri, &pod).await.unwrap();
    let cpus = |id: &str| p::ContainerUpdate {
        container_id: id.into(),
        linux: Some(p::LinuxContainerUpdate {
            resources: Some(p::LinuxResources {
                cpu: Some(p::LinuxCpu {
                    cpus: "1".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }),
        ignore_failure: false,
    };
    answers(&m, p::ContainerAdjustment::default(), vec![cpus(&other)]);
    create(&cri, &pod).await.unwrap();
    let updates = mock.st.lock().unwrap().updates.clone();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].0, other);
    assert_eq!(updates[0].1.cpuset_cpus.as_deref(), Some("1"));
}

#[tokio::test]
async fn a_plugin_may_not_update_the_container_being_created() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CREATE));
    connect(&a, &m, "10", "greedy").await.0.unwrap();
    m.on("CreateContainer", |bytes| {
        let r = p::CreateContainerRequest::decode(bytes).unwrap();
        Ok(p::CreateContainerResponse {
            adjust: None,
            update: vec![p::ContainerUpdate {
                container_id: r.container.unwrap().id,
                ..Default::default()
            }],
            evict: vec![],
        }
        .encode_to_vec())
    });
    let pod = run_pod(&cri).await;
    let e = create(&cri, &pod).await.unwrap_err();
    assert!(e.message().contains("during creation"), "{e}");
    assert!(mock.st.lock().unwrap().containers.is_empty());
}

/// A plugin that connects while containers are made loses none: each is in
/// what it is synchronized with, or it is told of its creation after.
#[tokio::test(start_paused = true)]
async fn a_plugin_that_synchronizes_while_containers_are_made_loses_none() {
    let (mock, cri, a) = cri_with_nri();
    let pod = run_pod(&cri).await;
    let before = create(&cri, &pod).await.unwrap();
    let m = Arc::new(MockPlugin::new(&[Event::CreateContainer]));
    // (its Synchronize takes two seconds: the time of the specs of critest)
    m.delay("Synchronize", Duration::from_secs(2));
    let connecting = tokio::spawn({
        let (a, m) = (a.clone(), m.clone());
        async move { connect(&a, &m, "10", "late").await.0.map(|_| ()) }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let during: Vec<_> = (1..4)
        .map(|attempt| {
            let (cri, pod) = (cri.clone(), pod.clone());
            tokio::spawn(async move { create_attempt(&cri, &pod, attempt).await.unwrap() })
        })
        .collect();
    connecting.await.unwrap().unwrap();
    let mut made = vec![before];
    for c in during {
        made.push(c.await.unwrap());
    }
    let after = create(&cri, &pod).await.unwrap();
    made.push(after);
    let synced: Vec<String> = m
        .requests::<p::SynchronizeRequest>("Synchronize")
        .into_iter()
        .flat_map(|s| s.containers.into_iter().map(|c| c.id))
        .collect();
    let told: Vec<String> = m
        .requests::<p::CreateContainerRequest>("CreateContainer")
        .into_iter()
        .filter_map(|r| r.container.map(|c| c.id))
        .collect();
    for id in &made {
        let n = synced.iter().chain(&told).filter(|c| *c == id).count();
        assert_eq!(n, 1, "{id}: in the state {synced:?}, told {told:?}");
    }
    // (the plugin was told of the ones made after it synchronized)
    let calls = m.methods();
    let sync_at = calls.iter().position(|c| c == "Synchronize").unwrap();
    assert!(calls[..sync_at].iter().all(|c| c != "CreateContainer"));
    assert_eq!(mock.st.lock().unwrap().containers.len(), made.len());
}

/// A container whose create the kubelet gave up is told of once, whether
/// the retry gets it or it is removed because none came.
#[tokio::test(start_paused = true)]
async fn the_plugins_are_told_once_of_a_container_whose_create_was_dropped() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&[
        Event::CreateContainer,
        Event::PostCreateContainer,
        Event::StopContainer,
        Event::RemoveContainer,
    ]));
    connect(&a, &m, "10", "watcher").await.0.unwrap();
    m.delay("CreateContainer", Duration::from_millis(1500));
    let pod = run_pod(&cri).await;
    let give_up = || async {
        let given_up = Duration::from_millis(500);
        tokio::time::timeout(given_up, create(&cri, &pod))
            .await
            .unwrap_err();
    };
    give_up().await;
    give_up().await;
    let id = create(&cri, &pod).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(names(&m), ["CreateContainer", "PostCreateContainer"]);
    assert_eq!(mock.st.lock().unwrap().containers.len(), 1);

    cri.remove_container(Request::new(RemoveContainerRequest { container_id: id }))
        .await
        .unwrap();
    give_up().await;
    tokio::time::sleep(Duration::from_secs(3600)).await;
    let once = [
        "CreateContainer",
        "PostCreateContainer",
        "StopContainer",
        "RemoveContainer",
    ];
    assert_eq!(names(&m), [once, once].concat());
    assert!(mock.st.lock().unwrap().containers.is_empty());
}

/// A plugin that hears of the containers from their creation to their end,
/// and of the end of their pod.
async fn watcher(a: &velarx_cri::nri::Adaptation) -> Arc<MockPlugin> {
    let m = Arc::new(MockPlugin::new(&[
        Event::CreateContainer,
        Event::StopContainer,
        Event::RemoveContainer,
        Event::RemovePodSandbox,
    ]));
    connect(a, &m, "10", "watcher").await.0.unwrap();
    m
}

/// Create a container that waits in its initialization, for the gate; the
/// call is given up.
async fn give_up(mock: &Mock, cri: &Cri<Mock>, pod: &str) -> Arc<tokio::sync::Notify> {
    let gate = Arc::new(tokio::sync::Notify::new());
    mock.st.lock().unwrap().init_gate = Some(gate.clone());
    tokio::time::timeout(Duration::from_millis(500), create(cri, pod))
        .await
        .unwrap_err();
    gate
}

const TOLD: [&str; 3] = ["CreateContainer", "StopContainer", "RemoveContainer"];

/// The sandbox of a dropped create goes, named by its id or its name: the
/// plugins are told that its container is removed, whether it was made by
/// then or still being made.
#[tokio::test(start_paused = true)]
async fn the_plugins_are_told_the_container_of_a_dropped_create_goes_with_its_sandbox() {
    for (made, by_name) in [(true, false), (true, true), (false, false), (false, true)] {
        let (mock, cri, a) = cri_with_nri();
        let m = watcher(&a).await;
        let mut pod = run_pod(&cri).await;
        let gate = give_up(&mock, &cri, &pod).await;
        if made {
            gate.notify_one();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if by_name {
            pod = mock.st.lock().unwrap().pods[0].name.clone();
        }
        cri.stop_pod_sandbox(Request::new(StopPodSandboxRequest {
            pod_sandbox_id: pod.clone(),
        }))
        .await
        .unwrap();
        assert_eq!(names(&m), TOLD[..2], "made: {made}, by name: {by_name}");
        cri.remove_pod_sandbox(Request::new(RemovePodSandboxRequest {
            pod_sandbox_id: pod.clone(),
        }))
        .await
        .unwrap();
        if made {
            assert_eq!(names(&m), TOLD, "by name: {by_name}");
            assert_eq!(m.methods().last().unwrap(), "RemovePodSandbox");
        }
        gate.notify_one();
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(names(&m), TOLD, "made: {made}, by name: {by_name}");
    }
}

/// A RemoveContainer that comes while the container waits for a retry, while
/// it is initialized, or while it is removed because no retry came: the
/// plugins are told once that it is gone.
#[tokio::test(start_paused = true)]
async fn the_plugins_are_told_once_of_a_container_that_two_remove() {
    for when in ["kept", "initialized", "removed"] {
        let (mock, cri, a) = cri_with_nri();
        let m = watcher(&a).await;
        let pod = run_pod(&cri).await;
        let gate = give_up(&mock, &cri, &pod).await;
        let id = mock.st.lock().unwrap().containers[0].id.clone();
        if when != "initialized" {
            gate.notify_one();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if when == "removed" {
            let removal = Arc::new(tokio::sync::Notify::new());
            mock.st.lock().unwrap().remove_gate = Some(removal.clone());
            mock.remove_reached.notified().await;
            mock.st.lock().unwrap().remove_gate = None;
            // (told slowly: the other finds them being told)
            m.delay("StopContainer", Duration::from_millis(500));
            removal.notify_one();
        }
        cri.remove_container(Request::new(RemoveContainerRequest { container_id: id }))
            .await
            .unwrap();
        gate.notify_one();
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(names(&m), TOLD, "{when}");
    }
}

/// The container of a dropped create that went from the engine with no call
/// of the CRI (with its image, or by the command line): the plugins are told
/// when its time for a retry is over.
#[tokio::test(start_paused = true)]
async fn the_plugins_are_told_of_a_kept_container_that_the_engine_lost() {
    let (mock, cri, a) = cri_with_nri();
    let m = watcher(&a).await;
    let pod = run_pod(&cri).await;
    give_up(&mock, &cri, &pod).await.notify_one();
    tokio::time::sleep(Duration::from_millis(500)).await;
    mock.st.lock().unwrap().containers.clear();
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(names(&m), TOLD);
}
