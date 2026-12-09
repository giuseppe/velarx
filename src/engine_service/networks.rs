// SPDX-License-Identifier: Apache-2.0
//! The calls on networks.

use super::*;

pub(super) async fn create(
    engine: &Engine,
    spec: NetworkSpec,
    ignore_if_exists: bool,
) -> Result<NetworkCreated, EngineError> {
    engine
        .api(ErrorKind::Network, |state| async move {
            podman::networks::create_of(&state, &spec, ignore_if_exists).await
        })
        .await
        .map(|(changed, network)| NetworkCreated { changed, network })
}

pub(super) async fn inspect(
    engine: &Engine,
    name: String,
) -> Result<NetworkInspected, EngineError> {
    engine
        .api(ErrorKind::Network, |state| async move {
            podman::networks::inspect_of(&state, &name).await
        })
        .await
        .map(|network| NetworkInspected { network })
}

pub(super) async fn list(
    engine: &Engine,
    more: bool,
    filters: Vec<Filter>,
) -> impl futures::Stream<Item = Result<zlink::Reply<NetworkListed>, EngineError>> + Unpin {
    let listed = async {
        let filters = filters_of(filters)?;
        engine
            .api(ErrorKind::Network, |state| async move {
                podman::networks::list_of(&state, &filters).await
            })
            .await
    }
    .await;
    list_replies(more, "NetworkList", listed, |network| NetworkListed {
        network,
    })
}

pub(super) async fn exists(engine: &Engine, name: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Network, |state| async move {
            podman::networks::exists_of(&state, &name)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn remove(
    engine: &Engine,
    name: String,
    force: bool,
    timeout: Option<u64>,
) -> Result<NetworkRemoved, EngineError> {
    engine
        .api(ErrorKind::Network, |state| async move {
            podman::networks::remove_of(&state, &name, force, timeout)
                .await
                .map(|(name, warnings)| NetworkRemoved { name, warnings })
        })
        .await
}

pub(super) async fn prune(engine: &Engine, filters: Vec<Filter>) -> Result<Pruned, EngineError> {
    let filters = filters_of(filters)?;
    engine
        .api(ErrorKind::Network, |state| async move {
            podman::networks::prune_of(&state, &filters).await
        })
        .await
        .map(|removed| Pruned { removed })
}

pub(super) async fn update(
    engine: &Engine,
    name: String,
    add_dns_servers: Vec<String>,
    remove_dns_servers: Vec<String>,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Network, |state| async move {
            podman::networks::update_of(&state, &name, &add_dns_servers, &remove_dns_servers)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn connect(
    engine: &Engine,
    name: String,
    container: String,
    ip: Option<String>,
    ip6: Option<String>,
    mac: Option<String>,
    aliases: Vec<String>,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Network, |state| async move {
            podman::networks::connect_of(&state, &name, &container, ip, ip6, mac, &aliases)
                .await
                .map(|_| Ack {})
        })
        .await
}

pub(super) async fn reload(
    engine: &Engine,
    container: String,
    if_configured: bool,
) -> Result<Id, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::networks::reload_of(&state, &container, if_configured)
                .await
                .map(|id| Id { id })
        })
        .await
}

pub(super) async fn disconnect(
    engine: &Engine,
    name: String,
    container: String,
    force: bool,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Network, |state| async move {
            podman::networks::disconnect_of(&state, &name, &container, force)
                .await
                .map(|_| Ack {})
        })
        .await
}
