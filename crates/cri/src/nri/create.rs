// SPDX-License-Identifier: Apache-2.0
//! The creation of a container with the plugins of NRI: the engine says what
//! it would make (`container_preview`), the plugins are shown that and
//! answer what they change, and the engine makes the container again with
//! their answers, which it checks and applies.  Nothing exists in the engine
//! until the last step, so a container that the plugins are still told of is
//! not listed, and one that fails leaves nothing.

use std::collections::BTreeMap;
use tracing::debug;
use velarx_nri_core::Spec;
use velarx_nri_proto::Container;
use velarx_proto::nri::{spec_of_oci, NriAdjust, NriAnswer};
use velarx_proto::request::CreateContainerRequest;

use super::state::Nri;
use super::{view, Failure};
use crate::engine::{Engine, EngineError};
use velarx_nri_proto::Event;

/// Why the container was not made.
#[derive(Debug, thiserror::Error)]
pub enum CreateError {
    #[error("{0}")]
    Plugins(Failure),
    #[error("{0}")]
    Engine(EngineError),
    /// What the CRI says of the container cannot be read.
    #[error("{0}")]
    Meta(crate::meta::MetaError),
}

/// An id for a container that does not exist yet: the engine makes it with
/// that one, so that the plugins and the container have the same.
fn new_id() -> String {
    let mut raw = [0u8; 32];
    rustix::rand::getrandom(&mut raw, rustix::rand::GetRandomFlags::empty()).expect("getrandom");
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

impl Nri {
    /// Make the container of `request` in the pod `pod_id` (whose annotations
    /// are `pod_annotations`): its id.
    pub async fn create<E: Engine>(
        &self,
        engine: &E,
        pod_id: &str,
        pod_annotations: &BTreeMap<String, String>,
        request: &CreateContainerRequest,
    ) -> Result<String, CreateError> {
        if let Some(missing) = self.adaptation.missing(pod_annotations) {
            return Err(CreateError::Plugins(Failure::Missing(missing)));
        }
        let asked = !self
            .adaptation
            .subscribers(Event::CreateContainer)
            .is_empty()
            || !self
                .adaptation
                .subscribers(Event::ValidateContainerAdjustment)
                .is_empty();
        if !asked {
            return engine
                .container_create(request)
                .await
                .map_err(CreateError::Engine);
        }
        // (a configuration that changed between the preview and the create is
        // asked again, once)
        match self.attempt(engine, pod_id, request).await {
            Err(CreateError::Engine(EngineError::Changed(why))) => {
                debug!(
                    "NRI: the container is made differently: {why}: the plugins are asked again"
                );
                self.attempt(engine, pod_id, request).await
            }
            made => made,
        }
    }

    async fn attempt<E: Engine>(
        &self,
        engine: &E,
        pod_id: &str,
        request: &CreateContainerRequest,
    ) -> Result<String, CreateError> {
        let id = new_id();
        let mut request = request.clone();
        request.id = Some(id.clone());
        let Some(pod) = self.view_pod(engine, pod_id).await else {
            // (no plugin is connected any more)
            return engine
                .container_create(&request)
                .await
                .map_err(CreateError::Engine);
        };
        let preview = engine
            .container_preview(&request)
            .await
            .map_err(CreateError::Engine)?;
        let spec = spec_of_oci(&preview.spec);
        let base =
            view::draft(&id, pod_id, &request, &Spec::default()).map_err(CreateError::Meta)?;
        let show = |s: &Spec| view::with_spec(base.clone(), s);
        let created = match self
            .adaptation
            .create_container(&pod, &id, &spec, &show)
            .await
        {
            Ok(c) => c,
            Err(failure) => {
                self.abort(&pod, &show(&spec)).await;
                return Err(CreateError::Plugins(failure));
            }
        };
        let answers: Vec<NriAnswer> = created
            .answers
            .into_iter()
            .filter(|(_, a)| !a.is_empty())
            .map(|(plugin, adjustment)| NriAnswer { plugin, adjustment })
            .collect();
        request.nri = (!answers.is_empty()).then_some(NriAdjust {
            draft: preview.draft,
            answers,
        });
        match engine.container_create(&request).await {
            Ok(made) => {
                self.adaptation
                    .update(
                        "the creation of a container",
                        created.updates,
                        created.evictions,
                    )
                    .await;
                Ok(made)
            }
            Err(e) => {
                self.abort(&pod, &show(&spec)).await;
                Err(CreateError::Engine(e))
            }
        }
    }

    /// The plugins were asked and the container is not made: they are told
    /// it stopped and was removed.
    async fn abort(&self, pod: &velarx_nri_proto::PodSandbox, container: &Container) {
        self.adaptation.abort_container(pod, container).await;
    }
}
