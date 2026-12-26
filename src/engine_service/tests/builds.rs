// SPDX-License-Identifier: Apache-2.0
//! What a build asks of the engine: its holds, its cache, its commits.

use super::*;
use crate::engine_service::builds as ops;

/// A new hold, as the build keeps it: its name and its descriptor.
async fn held(engine: &Engine) -> (String, OwnedFd) {
    let (held, fds) = ops::image_hold(engine).await;
    let held = held.unwrap();
    let fd = fds.into_iter().nth(held.hold as usize).unwrap();
    (held.name, fd)
}

/// A hold of a build is named in the staging directory and is its
/// descriptor: a pin names a live hold of a build, never a path, and an
/// image that is not there is not pinned.  Once its build closed it, it is
/// refused (`hold-ended`).
#[tokio::test]
async fn a_hold_of_a_build_pins_images_while_its_build_keeps_it() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let (name, fd) = held(&engine).await;
    assert!(name.starts_with("build-"), "{name}");
    let missing = "0".repeat(64);
    let pinned = ops::image_pin(&engine, name.clone(), missing.clone())
        .await
        .unwrap();
    assert_eq!(pinned.id, None);
    for bad in ["../x", "pull-1", "build-", "build-a/b", ""] {
        assert!(
            matches!(
                ops::image_pin(&engine, bad.into(), missing.clone()).await,
                Err(EngineError::InvalidArgument { .. })
            ),
            "{bad}"
        );
    }
    drop(fd);
    match ops::image_pin(&engine, name, missing).await {
        Err(EngineError::InvalidState { cause, .. }) => {
            assert_eq!(cause, velarx_proto::buildwork::HOLD_ENDED)
        }
        other => panic!("{other:?}"),
    }
}

/// The release of a hold ends it, and asked again is no error.
#[tokio::test]
async fn a_hold_is_released_once_and_again() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let (name, fd) = held(&engine).await;
    let kept = fd.try_clone().unwrap();
    ops::image_hold_release(&engine, name.clone(), 0, vec![fd])
        .await
        .unwrap();
    assert!(matches!(
        ops::image_pin(&engine, name.clone(), "x".into()).await,
        Err(EngineError::InvalidState { .. })
    ));
    ops::image_hold_release(&engine, name.clone(), 0, vec![kept])
        .await
        .unwrap();
    assert!(matches!(
        ops::image_hold_release(&engine, name, 0, Vec::new()).await,
        Err(EngineError::InvalidArgument { .. })
    ));
}

/// The build cache answers none for a step it has not recorded, and takes
/// only the hold of a build to pin in.
#[tokio::test]
async fn the_build_cache_has_no_step_it_was_not_told() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let (name, _fd) = held(&engine).await;
    let got = ops::cache_get(&engine, name, "scratch".into(), "k".into())
        .await
        .unwrap();
    assert_eq!(got.id, None);
    assert!(matches!(
        ops::cache_get(&engine, "/tmp".into(), "scratch".into(), "k".into()).await,
        Err(EngineError::InvalidArgument { .. })
    ));
}
