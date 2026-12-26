// SPDX-License-Identifier: Apache-2.0
//! The lifecycle of pods as the plugins of NRI are told of it.

use std::sync::Arc;
use std::time::Duration;

use super::nri_plugin::{connect, cri_with_nri, MockPlugin};
use super::runtime::{container_config, run_pod, sandbox_config};
use tonic::Request;
use velarx_cri::api::runtime_service_server::RuntimeService;
use velarx_cri::api::*;
use velarx_nri_proto as p;
use velarx_nri_proto::Event;
use velarx_ttrpc::Code;

const POD_EVENTS: [Event; 3] = [
    Event::RunPodSandbox,
    Event::StopPodSandbox,
    Event::RemovePodSandbox,
];

/// The names of the pod events the plugin got, in order, with the pod.
fn pod_events(m: &MockPlugin) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (method, payload) in m.calls_raw() {
        use prost::Message;
        let pod = match method.as_str() {
            "RunPodSandbox" => {
                p::RunPodSandboxRequest::decode(payload.as_slice())
                    .unwrap()
                    .pod
            }
            "StopPodSandbox" => {
                p::StopPodSandboxRequest::decode(payload.as_slice())
                    .unwrap()
                    .pod
            }
            "RemovePodSandbox" => {
                p::RemovePodSandboxRequest::decode(payload.as_slice())
                    .unwrap()
                    .pod
            }
            _ => continue,
        };
        out.push((method, pod.unwrap().id));
    }
    out
}

async fn stop(cri: &velarx_cri::service::Cri<super::mock::Mock>, id: &str) {
    cri.stop_pod_sandbox(Request::new(StopPodSandboxRequest {
        pod_sandbox_id: id.into(),
    }))
    .await
    .unwrap();
}

async fn remove(cri: &velarx_cri::service::Cri<super::mock::Mock>, id: &str) {
    cri.remove_pod_sandbox(Request::new(RemovePodSandboxRequest {
        pod_sandbox_id: id.into(),
    }))
    .await
    .unwrap();
}

#[tokio::test]
async fn plugins_are_told_a_pod_runs_stops_and_goes_with_what_the_kubelet_named() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&POD_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let id = run_pod(&cri).await;
    stop(&cri, &id).await;
    remove(&cri, &id).await;
    assert_eq!(
        pod_events(&m),
        [
            ("RunPodSandbox".to_string(), id.clone()),
            ("StopPodSandbox".to_string(), id.clone()),
            ("RemovePodSandbox".to_string(), id.clone())
        ]
    );
    let run = &m.requests::<p::RunPodSandboxRequest>("RunPodSandbox")[0];
    let pod = run.pod.as_ref().unwrap();
    assert_eq!(
        (pod.name.as_str(), pod.namespace.as_str(), pod.uid.as_str()),
        ("web", "default", "u1")
    );
}

#[tokio::test]
async fn a_second_stop_tells_the_plugins_nothing() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&POD_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let id = run_pod(&cri).await;
    stop(&cri, &id).await;
    stop(&cri, &id).await;
    stop(&cri, "no-such-pod").await;
    let stops = pod_events(&m)
        .into_iter()
        .filter(|e| e.0 == "StopPodSandbox")
        .count();
    assert_eq!(stops, 1);
}

#[tokio::test]
async fn removing_a_pod_that_was_not_stopped_stops_it_for_the_plugins_first() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&POD_EVENTS));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let id = run_pod(&cri).await;
    remove(&cri, &id).await;
    remove(&cri, &id).await;
    let names: Vec<String> = pod_events(&m).into_iter().map(|e| e.0).collect();
    assert_eq!(
        names,
        ["RunPodSandbox", "StopPodSandbox", "RemovePodSandbox"]
    );
}

#[tokio::test]
async fn a_container_in_a_sandbox_that_stopped_is_refused_and_not_told() {
    let (_, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&[
        Event::CreateContainer,
        Event::StopPodSandbox,
    ]));
    connect(&a, &m, "00", "events").await.0.unwrap();
    let id = run_pod(&cri).await;
    stop(&cri, &id).await;
    let e = cri
        .create_container(Request::new(CreateContainerRequest {
            pod_sandbox_id: id,
            config: Some(container_config()),
            sandbox_config: Some(sandbox_config()),
        }))
        .await
        .unwrap_err();
    assert_eq!(e.code(), tonic::Code::FailedPrecondition);
    assert!(!m.methods().contains(&"CreateContainer".to_string()));
}

#[tokio::test(start_paused = true)]
async fn a_pod_is_not_shown_while_the_plugins_are_told_it_runs() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&[Event::RunPodSandbox]));
    connect(&a, &m, "00", "slow").await.0.unwrap();
    m.delay("RunPodSandbox", Duration::from_millis(1500));
    let running = tokio::spawn({
        let cri = cri.clone();
        async move { run_pod(&cri).await }
    });
    // (the engine has the pod, the plugin has it, nobody else does)
    tokio::time::sleep(Duration::from_millis(500)).await;
    let id = mock.st.lock().unwrap().pods[0].id.clone();
    assert!(m.methods().contains(&"RunPodSandbox".to_string()));
    let listed = cri
        .list_pod_sandbox(Request::new(ListPodSandboxRequest { filter: None }))
        .await
        .unwrap()
        .into_inner()
        .items;
    assert!(listed.is_empty(), "{listed:?}");
    let status = cri
        .pod_sandbox_status(Request::new(PodSandboxStatusRequest {
            pod_sandbox_id: id.clone(),
            verbose: false,
        }))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::NotFound);
    let create = cri
        .create_container(Request::new(CreateContainerRequest {
            pod_sandbox_id: id.clone(),
            config: Some(container_config()),
            sandbox_config: Some(sandbox_config()),
        }))
        .await
        .unwrap_err();
    assert_eq!(create.code(), tonic::Code::NotFound);
    assert_eq!(running.await.unwrap(), id);
    // when the plugins are done the pod is there
    let listed = cri
        .list_pod_sandbox(Request::new(ListPodSandboxRequest { filter: None }))
        .await
        .unwrap()
        .into_inner()
        .items;
    assert_eq!(listed.len(), 1);
}

#[tokio::test]
async fn a_plugin_that_fails_the_run_leaves_no_pod_and_the_retry_works() {
    let (mock, cri, a) = cri_with_nri();
    let m = Arc::new(MockPlugin::new(&POD_EVENTS));
    connect(&a, &m, "00", "fails-once").await.0.unwrap();
    let first = std::sync::atomic::AtomicBool::new(true);
    m.on("RunPodSandbox", move |_| {
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            Err(velarx_ttrpc::Status::new(Code::Internal, "induced failure"))
        } else {
            Ok(Vec::new())
        }
    });
    let e = cri
        .run_pod_sandbox(Request::new(RunPodSandboxRequest {
            config: Some(sandbox_config()),
            runtime_handler: String::new(),
        }))
        .await
        .unwrap_err();
    assert!(e.message().contains("induced failure"), "{e}");
    assert!(mock.st.lock().unwrap().pods.is_empty());
    let names: Vec<String> = pod_events(&m).into_iter().map(|e| e.0).collect();
    assert_eq!(
        names,
        ["RunPodSandbox", "StopPodSandbox", "RemovePodSandbox"]
    );
    // the retry, the same sandbox
    let id = run_pod(&cri).await;
    assert_eq!(mock.st.lock().unwrap().pods.len(), 1);
    assert!(!id.is_empty());
}

#[tokio::test]
async fn without_a_plugin_nothing_is_read_for_nri() {
    let (mock, cri, _) = cri_with_nri();
    let id = run_pod(&cri).await;
    stop(&cri, &id).await;
    remove(&cri, &id).await;
    // (only what the CRI itself asks of the engine)
    let calls = mock.calls();
    assert!(calls.iter().all(|c| c.starts_with("pod_")), "{calls:?}");
}

#[tokio::test]
async fn a_restart_does_not_tell_the_plugins_again_that_a_pod_stopped() {
    let (mock, cri, a) = cri_with_nri();
    let id = run_pod(&cri).await;
    stop(&cri, &id).await;
    // a new frontend over the same engine
    let again = velarx_cri::service::Cri::new(
        mock.clone(),
        Arc::new(velarx_cri::stream::Sessions::default()),
        "127.0.0.1:1".into(),
    )
    .with_settings(crate::mock::settings())
    .with_nri(a.clone());
    again.seed_nri().await.unwrap();
    let m = Arc::new(MockPlugin::new(&POD_EVENTS));
    connect(&a, &m, "00", "late").await.0.unwrap();
    stop(&again, &id).await;
    assert!(pod_events(&m).is_empty());
}

#[tokio::test]
async fn the_verbose_status_names_the_plugins_in_the_order_they_are_called() {
    let (_, cri, a) = cri_with_nri();
    let status = |cri: Arc<velarx_cri::service::Cri<super::mock::Mock>>| async move {
        let r = cri
            .status(Request::new(StatusRequest { verbose: true }))
            .await
            .unwrap()
            .into_inner();
        let config: serde_json::Value = serde_json::from_str(&r.info["config"]).unwrap();
        config["nriPlugins"].clone()
    };
    assert_eq!(status(cri.clone()).await, serde_json::json!([]));
    for (idx, name) in [("20", "b"), ("10", "a")] {
        let m = Arc::new(MockPlugin::new(&[]));
        connect(&a, &m, idx, name).await.0.unwrap();
    }
    assert_eq!(status(cri).await, serde_json::json!(["10-a", "20-b"]));
}
