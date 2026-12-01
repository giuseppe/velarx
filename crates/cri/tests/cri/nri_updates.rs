// SPDX-License-Identifier: Apache-2.0
//! Changes of resources, as the plugins of NRI see and make them.

#![allow(
    clippy::result_large_err,
    reason = "tonic::Status is the error of every call of the CRI"
)]

use std::sync::Arc;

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
use velarx_ttrpc::Code;

async fn running(cri: &Cri<Mock>) -> (String, String) {
    let pod = run_pod(cri).await;
    let id = cri
        .create_container(Request::new(CreateContainerRequest {
            pod_sandbox_id: pod.clone(),
            config: Some(container_config()),
            sandbox_config: Some(sandbox_config()),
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
    (pod, id)
}

async fn update(cri: &Cri<Mock>, id: &str, cpus: &str) -> Result<(), tonic::Status> {
    cri.update_container_resources(Request::new(UpdateContainerResourcesRequest {
        container_id: id.into(),
        linux: Some(LinuxContainerResources {
            cpuset_cpus: cpus.into(),
            memory_limit_in_bytes: 1 << 20,
            ..Default::default()
        }),
        windows: None,
        annotations: Default::default(),
    }))
    .await
    .map(|_| ())
}

fn cpus(id: &str, cpus: &str) -> p::ContainerUpdate {
    p::ContainerUpdate {
        container_id: id.into(),
        linux: Some(p::LinuxContainerUpdate {
            resources: Some(p::LinuxResources {
                cpu: Some(p::LinuxCpu {
                    cpus: cpus.into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }),
        ignore_failure: false,
    }
}

const UPDATES: [Event; 2] = [Event::UpdateContainer, Event::PostUpdateContainer];

#[tokio::test]
async fn the_plugins_see_the_update_of_a_container_and_are_told_when_it_is_done() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&UPDATES));
    connect(&a, &m, "10", "watcher").await.0.unwrap();
    let (_, id) = running(&cri).await;
    update(&cri, &id, "0-1").await.unwrap();
    let seen = &m.requests::<p::UpdateContainerRequest>("UpdateContainer")[0];
    assert_eq!(seen.container.as_ref().unwrap().id, id);
    let r = seen.linux_resources.as_ref().unwrap();
    assert_eq!(r.cpu.as_ref().unwrap().cpus, "0-1");
    assert_eq!(
        r.memory.as_ref().unwrap().limit.as_ref().unwrap().value,
        1 << 20
    );
    let calls = m.methods();
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.contains("Update"))
            .collect::<Vec<_>>(),
        ["UpdateContainer", "PostUpdateContainer"]
    );
    assert_eq!(mock.st.lock().unwrap().updates.len(), 1);
}

#[tokio::test]
async fn a_plugin_that_fails_the_update_leaves_the_container_as_it_is() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&UPDATES));
    connect(&a, &m, "10", "refuses").await.0.unwrap();
    let (_, id) = running(&cri).await;
    m.fail("UpdateContainer", Code::Internal, "not now");
    let e = update(&cri, &id, "0").await.unwrap_err();
    assert!(e.message().contains("not now"), "{e}");
    assert!(mock.st.lock().unwrap().updates.is_empty());
    assert!(!m.methods().contains(&"PostUpdateContainer".to_string()));
}

#[tokio::test]
async fn a_plugin_changes_how_the_container_is_updated_and_what_others_get() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&UPDATES));
    connect(&a, &m, "10", "pinner").await.0.unwrap();
    let (pod, id) = running(&cri).await;
    let other = cri
        .create_container(Request::new(CreateContainerRequest {
            pod_sandbox_id: pod,
            config: Some(container_config()),
            sandbox_config: Some(sandbox_config()),
        }))
        .await
        .unwrap()
        .into_inner()
        .container_id;
    let (mine, theirs) = (id.clone(), other.clone());
    m.on("UpdateContainer", move |_| {
        Ok(p::UpdateContainerResponse {
            update: vec![cpus(&mine, "7"), cpus(&theirs, "8")],
            evict: vec![],
        }
        .encode_to_vec())
    });
    update(&cri, &id, "0-1").await.unwrap();
    let done = mock.st.lock().unwrap().updates.clone();
    // the update that was asked, then what the plugin made of it and asked
    assert_eq!(done[0].0, id);
    assert_eq!(done[0].1.cpuset_cpus.as_deref(), Some("0-1"));
    let by_id: std::collections::HashMap<_, _> = done[1..]
        .iter()
        .map(|(i, s)| (i.clone(), s.cpuset_cpus.clone()))
        .collect();
    assert_eq!(by_id[&id].as_deref(), Some("7"));
    assert_eq!(by_id[&other].as_deref(), Some("8"));
}

#[tokio::test]
async fn a_plugin_that_evicts_stops_the_container() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&UPDATES));
    connect(&a, &m, "10", "evictor").await.0.unwrap();
    let (_, id) = running(&cri).await;
    let target = id.clone();
    m.on("UpdateContainer", move |_| {
        Ok(p::UpdateContainerResponse {
            update: vec![],
            evict: vec![p::ContainerEviction {
                container_id: target.clone(),
                reason: "noisy".into(),
            }],
        }
        .encode_to_vec())
    });
    update(&cri, &id, "0").await.unwrap();
    assert!(mock.calls().contains(&format!("container_stop {id} 0")));
}

/// A plugin updates and evicts only containers of the CRI, by their whole
/// id: not one of another frontend of the engine, not a prefix.
#[tokio::test]
async fn a_plugin_reaches_only_the_containers_of_the_cri() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&UPDATES));
    connect(&a, &m, "10", "evictor").await.0.unwrap();
    let (_, id) = running(&cri).await;
    {
        let mut st = mock.st.lock().unwrap();
        let mut foreign = st.containers.iter().find(|c| c.id == id).unwrap().clone();
        foreign.id = "foreign".into();
        foreign.labels.clear();
        st.containers.push(foreign);
    }
    let prefix = id[..id.len() - 1].to_string();
    m.on("UpdateContainer", move |_| {
        let evict = |id: &str| p::ContainerEviction {
            container_id: id.into(),
            reason: "noisy".into(),
        };
        Ok(p::UpdateContainerResponse {
            update: vec![cpus("foreign", "7"), cpus(&prefix, "7")],
            evict: vec![evict("foreign"), evict(&prefix)],
        }
        .encode_to_vec())
    });
    update(&cri, &id, "0").await.unwrap();
    let calls = mock.calls();
    assert!(
        !calls.iter().any(|c| c.starts_with("container_stop")),
        "{calls:?}"
    );
    let updated: Vec<String> = mock
        .st
        .lock()
        .unwrap()
        .updates
        .iter()
        .map(|u| u.0.clone())
        .collect();
    assert_eq!(updated, [id]);
}

fn pod_update(pod: &str) -> UpdatePodSandboxResourcesRequest {
    UpdatePodSandboxResourcesRequest {
        pod_sandbox_id: pod.into(),
        overhead: Some(LinuxContainerResources {
            memory_limit_in_bytes: 1 << 20,
            ..Default::default()
        }),
        resources: Some(LinuxContainerResources {
            memory_limit_in_bytes: 2 << 20,
            cpu_shares: 512,
            ..Default::default()
        }),
    }
}

const POD_UPDATES: [Event; 2] = [Event::UpdatePodSandbox, Event::PostUpdatePodSandbox];

#[tokio::test]
async fn the_plugins_see_the_update_of_a_pod_and_are_told_when_it_is_done() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&POD_UPDATES));
    connect(&a, &m, "10", "watcher").await.0.unwrap();
    let pod = run_pod(&cri).await;
    cri.update_pod_sandbox_resources(Request::new(pod_update(&pod)))
        .await
        .unwrap();
    let seen = &m.requests::<p::UpdatePodSandboxRequest>("UpdatePodSandbox")[0];
    assert_eq!(seen.pod.as_ref().unwrap().id, pod);
    assert_eq!(
        seen.linux_resources
            .as_ref()
            .unwrap()
            .cpu
            .as_ref()
            .unwrap()
            .shares
            .as_ref()
            .unwrap()
            .value,
        512
    );
    assert_eq!(
        seen.overhead_linux_resources
            .as_ref()
            .unwrap()
            .memory
            .as_ref()
            .unwrap()
            .limit
            .as_ref()
            .unwrap()
            .value,
        1 << 20
    );
    assert_eq!(
        m.methods().iter().filter(|c| c.contains("Update")).count(),
        2
    );
    assert_eq!(mock.st.lock().unwrap().pod_updates.len(), 1);
}

#[tokio::test]
async fn a_plugin_that_fails_the_update_of_a_pod_leaves_its_limits_and_a_late_one_does_not() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&POD_UPDATES));
    connect(&a, &m, "10", "refuses").await.0.unwrap();
    let pod = run_pod(&cri).await;
    m.fail("UpdatePodSandbox", Code::Internal, "no room");
    let e = cri
        .update_pod_sandbox_resources(Request::new(pod_update(&pod)))
        .await
        .unwrap_err();
    assert!(e.message().contains("no room"), "{e}");
    assert!(mock.st.lock().unwrap().pod_updates.is_empty());
    assert!(!m.methods().contains(&"PostUpdatePodSandbox".to_string()));
    // an error after the change does not undo it
    m.on("UpdatePodSandbox", |_| Ok(Vec::new()));
    m.fail("PostUpdatePodSandbox", Code::Internal, "late");
    cri.update_pod_sandbox_resources(Request::new(pod_update(&pod)))
        .await
        .unwrap();
    assert_eq!(mock.st.lock().unwrap().pod_updates.len(), 1);
}

#[tokio::test]
async fn a_plugin_without_the_calls_of_the_update_gets_a_state_change() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&[
        Event::UpdatePodSandbox,
        Event::UpdateContainer,
    ]));
    connect(&a, &m, "10", "old").await.0.unwrap();
    m.fail("UpdatePodSandbox", Code::Unimplemented, "no");
    m.fail("UpdateContainer", Code::Unimplemented, "no");
    let (pod, id) = running(&cri).await;
    cri.update_pod_sandbox_resources(Request::new(pod_update(&pod)))
        .await
        .unwrap();
    update(&cri, &id, "0").await.unwrap();
    let events: Vec<i32> = m
        .requests::<p::StateChangeEvent>("StateChange")
        .into_iter()
        .map(|e| e.event)
        .collect();
    assert_eq!(
        events,
        [
            Event::UpdatePodSandbox as i32,
            Event::UpdateContainer as i32
        ]
    );
}
