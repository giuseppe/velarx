// SPDX-License-Identifier: Apache-2.0
//! What a build (`velarx-build`, a client of the engine) asks of the engine:
//! the holds of its images, its cache and its commits.

use super::*;

/// A new hold of a build, handed over to the build: its directory,
/// locked, is the one descriptor of the reply.  The engine keeps nothing of
/// it (`Hold::hand_over`): the hold lives as long as the build keeps it,
/// whatever becomes of the engine.
pub(super) async fn image_hold(engine: &Engine) -> (Result<BuildHeld, EngineError>, Vec<OwnedFd>) {
    let held = engine
        .api(ErrorKind::Image, |state| async move {
            let hold = state.image_service.hold_build()?;
            let name = hold.name().to_string();
            Ok((BuildHeld { name, hold: 0 }, vec![hold.hand_over()]))
        })
        .await;
    with_fds(held)
}

/// End the hold `name` whose descriptor the build gives back.  The
/// descriptor proves the caller holds it; one that is not the hold any more
/// (it ended) is no error.
pub(super) async fn image_hold_release(
    engine: &Engine,
    name: String,
    hold: u32,
    fds: Vec<OwnedFd>,
) -> Result<Ack, EngineError> {
    check_hold(&name)?;
    let mut fds = Descriptors::new(fds);
    let fd = fds
        .take("the hold", hold)
        .and_then(|f| fds.finish().map(|()| f))
        .map_err(EngineError::invalid)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            // (let go as it is dropped)
            let _adopted = state.image_service.adopt_build_hold(&name, fd)?;
            Ok(Ack {})
        })
        .await
}

/// Whether `hold` is the name of a hold of a build (`build-<uuid>`): a name
/// in the staging directory, never a path.
pub(super) fn check_hold(hold: &str) -> Result<(), EngineError> {
    let named = hold
        .strip_prefix("build-")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'));
    if named {
        Ok(())
    } else {
        Err(EngineError::invalid(format!(
            "{}: not the name of a hold of a build",
            velarx_types::printable(hold)
        )))
    }
}

/// `hold` names a hold of a build that its build holds: a call that pins in
/// one that ended is refused (`hold-ended`), what it pinned would stay
/// until a sweep.
pub(super) fn live_hold(engine: &Engine, hold: &str) -> Result<(), EngineError> {
    check_hold(hold)?;
    match engine.state.image_service.build_hold_live(hold) {
        Ok(true) => Ok(()),
        Ok(false) => Err(EngineError::InvalidState {
            cause: velarx_proto::buildwork::HOLD_ENDED.into(),
            message: format!("the hold {hold} ended"),
        }),
        Err(e) => Err(EngineError::failed(e.to_string())),
    }
}

pub(super) async fn image_pin(
    engine: &Engine,
    hold: String,
    reference: String,
) -> Result<MaybeImage, EngineError> {
    live_hold(engine, &hold)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            let id = state.image_service.pin_image(&hold, &reference).await?;
            Ok(MaybeImage { id })
        })
        .await
}

pub(super) async fn cache_get(
    engine: &Engine,
    hold: String,
    parent: String,
    key: String,
) -> Result<MaybeImage, EngineError> {
    live_hold(engine, &hold)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            let id = state
                .image_service
                .build_cache_get(&parent, &key, &hold)
                .await?;
            Ok(MaybeImage { id })
        })
        .await
}

pub(super) async fn cache_put(
    engine: &Engine,
    hold: String,
    parent: String,
    key: String,
    id: String,
) -> Result<Ack, EngineError> {
    live_hold(engine, &hold)?;
    engine
        .api(ErrorKind::Image, |state| async move {
            state
                .image_service
                .build_cache_put(&parent, &key, &id)
                .await?;
            Ok(Ack {})
        })
        .await
}
