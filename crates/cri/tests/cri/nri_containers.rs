// SPDX-License-Identifier: Apache-2.0
//! The lifecycle of containers as the plugins of NRI are told of it.

use std::sync::Arc;
use std::time::Duration;

use super::mock::Mock;
use super::nri_plugin::{connect, cri_with_nri, MockPlugin};
use super::runtime::{container_config, run_pod, sandbox_config};
use prost::Message;
use tonic::Request;
use velarx_cri::api::runtime_service_server::RuntimeService;
use velarx_cri::api::*;
use velarx_cri::service::Cri;
use velarx_nri_proto as p;
use velarx_nri_proto::Event;

const CONTAINER_EVENTS: [Event; 6] = [
    Event::CreateContainer,
    Event::StartContainer,
    Event::StopContainer,
    Event::RemoveContainer,
    Event::PostStartContainer,
    Event::StopPodSandbox,
];

/// The container events the plugin got: the method, the container id and
/// its name.
fn container_events(m: &MockPlugin) -> Vec<(String, String, String)> {
    m.calls_raw()
        .into_iter()
        .filter_map(|(method, bytes)| {
            let c = match method.as_str() {
                "StartContainer" => {
                    p::StartContainerRequest::decode(bytes.as_slice())
                        .unwrap()
                        .container
                }
                "PostStartContainer" => {
                    p::PostStartContainerRequest::decode(bytes.as_slice())
                        .unwrap()
                        .container
                }
                "StopContainer" => {
                    p::StopContainerRequest::decode(bytes.as_slice())
                        .unwrap()
                        .container
                }
                "RemoveContainer" => {
                    p::RemoveContainerRequest::decode(bytes.as_slice())
                        .unwrap()
                        .container
                }
                _ => return None,
            }?;
            Some((method, c.id, c.name))
        })
        .collect()
}

fn names(m: &MockPlugin) -> Vec<String> {
    container_events(m).into_iter().map(|e| e.0).collect()
}

async fn made(cri: &Cri<Mock>, pod: &str) -> String {
    cri.create_container(Request::new(CreateContainerRequest {
        pod_sandbox_id: pod.into(),
        config: Some(container_config()),
        sandbox_config: Some(sandbox_config()),
    }))
    .await
    .unwrap()
    .into_inner()
    .container_id
}

async fn start(cri: &Cri<Mock>, id: &str) {
    cri.start_container(Request::new(StartContainerRequest {
        container_id: id.into(),
    }))
    .await
    .unwrap();
}

async fn stop(cri: &Cri<Mock>, id: &str) {
    cri.stop_container(Request::new(StopContainerRequest {
        container_id: id.into(),
        timeout: 0,
    }))
    .await
    .unwrap();
}

async fn remove(cri: &Cri<Mock>, id: &str) {
    cri.remove_container(Request::new(RemoveContainerRequest {
        container_id: id.into(),
    }))
    .await
    .unwrap();
}

#[tokio::test]
async fn plugins_are_told_a_container_starts_stops_and_goes_in_order() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CONTAINER_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let pod = run_pod(&cri).await;
    let id = made(&cri, &pod).await;
    start(&cri, &id).await;
    stop(&cri, &id).await;
    remove(&cri, &id).await;
    assert_eq!(
        container_events(&m),
        [
            "StartContainer",
            "PostStartContainer",
            "StopContainer",
            "RemoveContainer"
        ]
        .map(|e| (e.to_string(), id.clone(), "main".to_string()))
    );
}

/// The plugins are shown the annotations of the configuration of a container
/// at every event (CRI-O's), the empty ones too.
#[tokio::test]
async fn the_annotations_of_a_container_are_those_of_its_configuration() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CONTAINER_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let pod = run_pod(&cri).await;
    let id = made(&cri, &pod).await;
    start(&cri, &id).await;
    stop(&cri, &id).await;
    let seen: Vec<_> = m
        .calls_raw()
        .into_iter()
        .filter_map(|(method, bytes)| match method.as_str() {
            "StartContainer" => {
                p::StartContainerRequest::decode(bytes.as_slice())
                    .unwrap()
                    .container
            }
            "StopContainer" => {
                p::StopContainerRequest::decode(bytes.as_slice())
                    .unwrap()
                    .container
            }
            _ => None,
        })
        .map(|c| c.annotations.into_iter().collect::<Vec<_>>())
        .collect();
    let want: Vec<(String, String)> = vec![
        ("empty".into(), String::new()),
        ("from.spec".into(), "1".into()),
    ];
    assert_eq!(seen.len(), 2);
    for mut annotations in seen {
        annotations.sort();
        assert_eq!(annotations, want);
    }
}

/// A plugin that connects later is synchronized with the same annotations
/// of the containers: those of their configurations.
#[tokio::test]
async fn the_snapshot_has_the_annotations_of_the_configurations() {
    let (mock, cri, _) = cri_with_nri();
    let pod = run_pod(&cri).await;
    let id = made(&cri, &pod).await;
    let snapshot = velarx_cri::nri::host::snapshot(mock.as_ref())
        .await
        .unwrap();
    let c = snapshot.containers.iter().find(|c| c.id == id).unwrap();
    let mut annotations: Vec<_> = c.annotations.clone().into_iter().collect();
    annotations.sort();
    assert_eq!(
        annotations,
        [
            ("empty".to_string(), String::new()),
            ("from.spec".to_string(), "1".to_string())
        ]
    );
}

#[tokio::test]
async fn a_container_that_is_stopped_twice_is_told_once() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CONTAINER_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let pod = run_pod(&cri).await;
    let id = made(&cri, &pod).await;
    start(&cri, &id).await;
    stop(&cri, &id).await;
    stop(&cri, &id).await;
    assert_eq!(
        names(&m).iter().filter(|n| *n == "StopContainer").count(),
        1
    );
}

#[tokio::test]
async fn removing_a_container_that_never_stopped_stops_it_for_the_plugins() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CONTAINER_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let pod = run_pod(&cri).await;
    let id = made(&cri, &pod).await;
    remove(&cri, &id).await;
    remove(&cri, &id).await;
    assert_eq!(names(&m), ["StopContainer", "RemoveContainer"]);
}

#[tokio::test]
async fn the_containers_of_a_pod_stop_before_it_does() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CONTAINER_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let pod = run_pod(&cri).await;
    let id = made(&cri, &pod).await;
    start(&cri, &id).await;
    cri.stop_pod_sandbox(Request::new(StopPodSandboxRequest {
        pod_sandbox_id: pod,
    }))
    .await
    .unwrap();
    let all: Vec<String> = m.calls_raw().into_iter().map(|c| c.0).collect();
    let tail: Vec<&str> = all
        .iter()
        .map(String::as_str)
        .filter(|n| matches!(*n, "StopContainer" | "StopPodSandbox"))
        .collect();
    assert_eq!(tail, ["StopContainer", "StopPodSandbox"]);
    // and a stop of the container that comes after says nothing more
    stop(&cri, &id).await;
    assert_eq!(
        names(&m).iter().filter(|n| *n == "StopContainer").count(),
        1
    );
}

async fn watching(
    cri: &Arc<Cri<Mock>>,
    mock: &Arc<Mock>,
) -> tokio::sync::mpsc::Sender<velarx_cri::engine::EngineEvent> {
    mock.st.lock().unwrap().hold_events = true;
    cri.watch_nri();
    for _ in 0..200 {
        if let Some(tx) = mock.st.lock().unwrap().events_held.clone() {
            return tx;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the frontend does not watch the events of the engine");
}

fn died(id: &str, pod: &str) -> velarx_cri::engine::EngineEvent {
    velarx_cri::engine::EngineEvent {
        object: "container".into(),
        container_id: id.into(),
        pod_id: pod.into(),
        action: "died".into(),
        time_ns: 1,
        attributes: [(velarx_cri::meta::KIND.to_string(), "container".to_string())].into(),
    }
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..400 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("{what}");
}

#[tokio::test]
async fn a_container_that_ends_by_itself_is_told_to_the_plugins_once() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CONTAINER_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let events = watching(&cri, &mock).await;
    let pod = run_pod(&cri).await;
    let id = made(&cri, &pod).await;
    start(&cri, &id).await;
    // (the engine's own events of other things are not stops)
    for action in ["start", "stop", "die"] {
        let mut e = died(&id, &pod);
        e.action = action.into();
        events.send(e).await.unwrap();
    }
    let mut foreign = died("other", &pod);
    foreign.attributes.clear();
    events.send(foreign).await.unwrap();
    events.send(died(&id, &pod)).await.unwrap();
    until("the stop", || {
        names(&m).contains(&"StopContainer".to_string())
    })
    .await;
    events.send(died(&id, &pod)).await.unwrap();
    // an explicit stop and the removal find it done
    stop(&cri, &id).await;
    remove(&cri, &id).await;
    until("the removal", || {
        names(&m).contains(&"RemoveContainer".to_string())
    })
    .await;
    assert_eq!(
        names(&m),
        [
            "StartContainer",
            "PostStartContainer",
            "StopContainer",
            "RemoveContainer"
        ]
    );
}

#[tokio::test]
async fn a_failure_of_a_plugin_at_stop_or_remove_does_not_fail_the_call() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CONTAINER_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    m.fail("StopContainer", velarx_ttrpc::Code::Internal, "no");
    m.fail("RemoveContainer", velarx_ttrpc::Code::Internal, "no");
    m.fail("StartContainer", velarx_ttrpc::Code::Internal, "no");
    let pod = run_pod(&cri).await;
    let id = made(&cri, &pod).await;
    start(&cri, &id).await;
    stop(&cri, &id).await;
    remove(&cri, &id).await;
}

#[tokio::test]
async fn what_a_plugin_asks_at_the_stop_of_a_container_is_done() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&CONTAINER_EVENTS));
    connect(&a, &m, "00", "balancer").await.0.unwrap();
    let pod = run_pod(&cri).await;
    let other = made(&cri, &pod).await;
    let id = made(&cri, &pod).await;
    start(&cri, &other).await;
    start(&cri, &id).await;
    let asked = other.clone();
    m.on("StopContainer", move |_| {
        Ok(p::StopContainerResponse {
            update: vec![p::ContainerUpdate {
                container_id: asked.clone(),
                linux: Some(p::LinuxContainerUpdate {
                    resources: Some(p::LinuxResources {
                        cpu: Some(p::LinuxCpu {
                            cpus: "0-3".into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                }),
                ignore_failure: false,
            }],
        }
        .encode_to_vec())
    });
    stop(&cri, &id).await;
    let updates = mock.st.lock().unwrap().updates.clone();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].0, other);
    assert_eq!(updates[0].1.cpuset_cpus.as_deref(), Some("0-3"));
}
