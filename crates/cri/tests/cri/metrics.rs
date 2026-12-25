// SPDX-License-Identifier: Apache-2.0
//! What the metrics count of the pulls and of the events of the engine.

use crate::mock::{Fail, Mock};
use std::sync::Arc;
use tonic::Request;
use velarx_cri::api::image_service_server::ImageService;
use velarx_cri::api::*;
use velarx_cri::engine::{EngineEvent, Followed};
use velarx_cri::metrics::Metrics;
use velarx_proto::workload::{BySource, TransferStats};

/// The lines of the metrics that start with `prefix`.
fn lines(m: &Metrics, prefix: &str) -> Vec<String> {
    m.render()
        .lines()
        .filter(|l| l.starts_with(prefix))
        .map(str::to_string)
        .collect()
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

#[tokio::test]
async fn the_pulls_of_pull_image_are_counted_with_their_bytes() {
    let metrics = Arc::new(Metrics::default());
    let (mock, cri) = Mock::cri_with(|c| {
        c.with_metrics(metrics.clone())
            .with_lazy(velarx_proto::lazy::LazyPolicy::Progressive)
    });
    mock.st.lock().unwrap().pull_stats = TransferStats {
        by_source: vec![
            BySource {
                name: "registry".into(),
                bytes: 4096,
                files: 3,
            },
            BySource {
                name: "store".into(),
                bytes: 1024,
                files: 0,
            },
        ],
        layers_cached: 1,
        duration_ms: 1,
        layer_sizes: vec![4000],
    };
    cri.pull_image(pull("alpine")).await.unwrap();
    // (a lazy pull that is made whole is one pull)
    mock.st.lock().unwrap().pull_not_lazy = true;
    cri.pull_image(pull("busybox")).await.unwrap();
    assert_eq!(mock.st.lock().unwrap().pulls.len(), 3);
    mock.st.lock().unwrap().pull_fails = Some(Fail::Unavailable);
    cri.pull_image(pull("nginx")).await.unwrap_err();
    assert_eq!(
        lines(&metrics, "velarx_cri_image_pulls_layer_size_"),
        [
            r#"velarx_cri_image_pulls_layer_size_bucket{le="1000"} 0"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="1000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="10000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="50000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="100000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="200000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="300000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="400000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="500000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="1000000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="10000000000"} 2"#,
            r#"velarx_cri_image_pulls_layer_size_bucket{le="+Inf"} 2"#,
            "velarx_cri_image_pulls_layer_size_sum 8000",
            "velarx_cri_image_pulls_layer_size_count 2",
        ]
    );
    assert_eq!(
        lines(&metrics, "velarx_cri_image_pulls_")[..4],
        [
            "velarx_cri_image_pulls_success_total 2",
            r#"velarx_cri_image_pulls_failure_total{error="Unavailable"} 1"#,
            "velarx_cri_image_pulls_bytes_total 8192",
            "velarx_cri_image_pulls_skipped_bytes_total 2048",
        ]
    );
}

/// The event `action` of the container `name` of the CRI (`kind`: with the
/// label of the CRI), with `attributes`.
fn event(action: &str, name: &str, kind: bool, attributes: &[(&str, &str)]) -> EngineEvent {
    let mut all: std::collections::BTreeMap<String, String> = attributes
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    if kind {
        all.insert(velarx_cri::meta::KIND.into(), "container".into());
    }
    EngineEvent {
        object: "container".into(),
        container_id: format!("id-{name}"),
        name: name.into(),
        pod_id: String::new(),
        action: action.into(),
        time_ns: 1,
        attributes: all,
    }
}

/// The events of the engine that `cri` follows, sent; returns when it
/// counted them (it follows again once they end).
async fn followed(mock: &Mock, cri: &Arc<velarx_cri::service::Cri<Mock>>, events: Vec<Followed>) {
    mock.st.lock().unwrap().hold_events = true;
    cri.watch_events();
    mock.events_held.notified().await;
    let held = mock.st.lock().unwrap().events_held.take().unwrap();
    for ev in events {
        held.send(ev).await.unwrap();
    }
    drop(held);
    mock.events_held.notified().await;
}

#[tokio::test(start_paused = true)]
async fn what_happens_to_the_containers_is_counted_from_the_events() {
    let metrics = Arc::new(Metrics::default());
    let (mock, cri) = Mock::cri_with(|c| c.with_metrics(metrics.clone()));
    let oom = [("oomKilled", "true")];
    followed(
        &mock,
        &cri,
        vec![
            event("died", "k8s_web_p_ns_u_0", true, &oom).into(),
            event("died", "k8s_web_p_ns_u_1", true, &oom).into(),
            event(
                "died",
                "k8s_web_p_ns_u_1",
                true,
                &[("containerExitCode", "1")],
            )
            .into(),
            Followed::Missed(7),
            event("died", "k8s_db_p_ns_u_0", true, &oom).into(),
            event("monitor_lost", "k8s_db_p_ns_u_0", true, &[]).into(),
            event(
                "seccomp_notified",
                "k8s_web_p_ns_u_0",
                true,
                &[("syscall", "mkdir"), ("times", "1")],
            )
            .into(),
            event(
                "seccomp_notified",
                "k8s_web_p_ns_u_0",
                true,
                &[("syscall", "mkdir"), ("times", "2")],
            )
            .into(),
            event("monitor_lost", "k8s_web_p_ns_u_1", true, &[]).into(),
            event("remove", "k8s_db_p_ns_u_0", true, &[]).into(),
            // (a container the CRI did not make)
            event("died", "web", false, &oom).into(),
        ],
    )
    .await;
    assert_eq!(
        lines(&metrics, "velarx_cri_containers_"),
        [
            "velarx_cri_containers_oom_total 3",
            r#"velarx_cri_containers_oom_count_total{name="k8s_web_p_ns_u_0"} 1"#,
            r#"velarx_cri_containers_oom_count_total{name="k8s_web_p_ns_u_1"} 1"#,
            "velarx_cri_containers_events_dropped_total 7",
            r#"velarx_cri_containers_stopped_monitor_count{name="k8s_web_p_ns_u_1"} 1"#,
            r#"velarx_cri_containers_seccomp_notifier_count_total{name="k8s_web_p_ns_u_0",syscall="mkdir"} 2"#,
        ]
    );
}
