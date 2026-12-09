// SPDX-License-Identifier: Apache-2.0
//! The calls on secrets.

use super::*;

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter for each field of the varlink call"
)]
pub(super) async fn create(
    engine: &Engine,
    name: String,
    driver: Option<String>,
    driver_opts: BTreeMap<String, String>,
    labels: BTreeMap<String, String>,
    replace: bool,
    ignore: bool,
    data: u32,
    fds: Vec<OwnedFd>,
) -> Result<Id, EngineError> {
    let data = secret_data(fds, data)?;
    let opts = velarx_core::services::CreateSecretOptions {
        driver,
        driver_opts: map_of(driver_opts)?,
        labels: map_of(labels)?,
        replace,
        ignore,
    };
    engine
        .api(ErrorKind::Secret, |state| async move {
            podman::secrets::create_of(&state, &name, opts, &data)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn list(
    engine: &Engine,
    more: bool,
    filters: Vec<Filter>,
) -> impl futures::Stream<Item = Result<zlink::Reply<SecretListed>, EngineError>> + Unpin {
    let listed = async {
        let filters = filters_of(filters)?;
        engine
            .api(ErrorKind::Secret, |state| async move {
                podman::secrets::list_of(&state, &filters).await
            })
            .await
    }
    .await;
    list_replies(more, "SecretList", listed, |secret| SecretListed { secret })
}

pub(super) async fn inspect(
    engine: &Engine,
    name: String,
    show_data: bool,
) -> (Result<SecretInspected, EngineError>, Vec<OwnedFd>) {
    let shown = engine
        .api(ErrorKind::Secret, |state| async move {
            podman::secrets::inspect_of(&state, &name, show_data).await
        })
        .await;
    with_fds(shown.and_then(secret_reply))
}

pub(super) async fn exists(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Secret, |state| async move {
            podman::secrets::exists_of(&state, &name)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn remove(engine: &Engine, name: String, all: bool) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Secret, |state| async move {
            if all {
                podman::secrets::remove_all_of(&state).await
            } else {
                podman::secrets::remove_of(&state, &name).await
            }
            .map(|_| Ack {})
        })
        .await
}
