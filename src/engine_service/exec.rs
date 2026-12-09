// SPDX-License-Identifier: Apache-2.0
//! The calls on the exec instances of containers.

use super::*;

pub(super) async fn resize(
    engine: &Engine,
    id: String,
    height: i64,
    width: i64,
    running: bool,
) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Exec, |state| async move {
            podman::exec::resize_of(&state, &id, height, width, running)
                .await
                .map(|()| Ack {})
        })
        .await
}

pub(super) async fn remove(engine: &Engine, id: String, force: bool) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Exec, |state| async move {
            podman::exec::remove_of(&state, &id, force).map(|()| Ack {})
        })
        .await
}

pub(super) async fn kill(engine: &Engine, id: String, signal: String) -> Result<Ack, EngineError> {
    engine
        .api(ErrorKind::Exec, |state| async move {
            podman::exec::kill_of(&state, &id, &signal).map(|()| Ack {})
        })
        .await
}

pub(super) async fn create(
    engine: &Engine,
    name: String,
    spec: ExecSpec,
) -> Result<Id, EngineError> {
    engine
        .api(ErrorKind::Container, |state| async move {
            podman::exec::create_of(&state, &name, &spec)
                .await
                .map(|id| Id { id })
        })
        .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter for each field of the varlink call"
)]
pub(super) async fn start(
    engine: &Engine,
    more: bool,
    preserved: Vec<OwnedFd>,
    id: String,
    input: bool,
    detach: bool,
    height: i64,
    width: i64,
    preserve_holes: Vec<u32>,
) -> impl futures::Stream<
    Item = (
        Result<zlink::Reply<SessionReply>, EngineError>,
        Vec<OwnedFd>,
    ),
> + Unpin {
    if !more {
        return session_failed(EngineError::invalid(
            "an exec session answers more than once: call it with more".into(),
        ));
    }
    let started = engine
        .api(ErrorKind::Exec, |state| async move {
            podman::exec::start_of(
                &state,
                &id,
                detach,
                (height, width),
                preserved,
                preserve_holes,
            )
            .await
        })
        .await;
    engine.exec_streams(started, input)
}

pub(super) async fn inspect(engine: &Engine, id: String) -> Result<ExecInspected, EngineError> {
    engine
        .api(ErrorKind::Exec, |state| async move {
            podman::exec::record_of(&state, &id)
        })
        .await
        .map(|exec| ExecInspected { exec })
}
