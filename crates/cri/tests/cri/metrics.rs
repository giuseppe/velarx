// SPDX-License-Identifier: Apache-2.0
//! What the metrics count of the pulls and of the events of the engine.

use crate::mock::{Fail, Mock};
use std::sync::Arc;
use tonic::Request;
use velarx_cri::api::image_service_server::ImageService;
use velarx_cri::api::*;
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
    };
    cri.pull_image(pull("alpine")).await.unwrap();
    // (a lazy pull that is made whole is one pull)
    mock.st.lock().unwrap().pull_not_lazy = true;
    cri.pull_image(pull("busybox")).await.unwrap();
    assert_eq!(mock.st.lock().unwrap().pulls.len(), 3);
    mock.st.lock().unwrap().pull_fails = Some(Fail::Unavailable);
    cri.pull_image(pull("nginx")).await.unwrap_err();
    assert_eq!(
        lines(&metrics, "velarx_cri_image_"),
        [
            "velarx_cri_image_pulls_success_total 2",
            r#"velarx_cri_image_pulls_failure_total{error="Unavailable"} 1"#,
            "velarx_cri_image_pulls_bytes_total 8192",
            "velarx_cri_image_pulls_skipped_bytes_total 2048",
            "velarx_cri_image_layer_reuse_total 2",
        ]
    );
}
