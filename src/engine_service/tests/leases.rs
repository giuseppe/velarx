// SPDX-License-Identifier: Apache-2.0
//! The leases of the pauses.

use super::*;

/// A lease ends the pause by itself, unless the pause was ended or the
/// lease replaced before.
#[tokio::test]
async fn a_lease_resumes_unless_it_was_cancelled_or_replaced() {
    use std::time::Duration;
    let leases = Arc::new(PauseLeases::default());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let ended = |what: &'static str| {
        let tx = tx.clone();
        async move {
            tx.send(what).unwrap();
        }
    };
    leases.arm(
        "cancelled",
        Duration::from_millis(10),
        true,
        ended("cancelled"),
    );
    leases.arm(
        "replaced",
        Duration::from_millis(10),
        true,
        ended("replaced old"),
    );
    leases.arm(
        "replaced",
        Duration::from_millis(40),
        true,
        ended("replaced new"),
    );
    leases.arm("expires", Duration::from_millis(20), true, ended("expires"));
    leases.cancel("cancelled");
    assert_eq!(rx.recv().await, Some("expires"));
    assert_eq!(rx.recv().await, Some("replaced new"));
    assert!(rx.try_recv().is_err());
    assert!(leases.armed.lock().unwrap().is_empty());
}

/// A lease read again from the database does not replace the timer
/// this engine armed for the container (a later pause's lease, or the
/// same one): its end stays the armed one.
#[tokio::test]
async fn a_lease_read_again_keeps_the_armed_one() {
    use std::time::Duration;
    let leases = Arc::new(PauseLeases::default());
    let token = |leases: &PauseLeases| leases.armed.lock().unwrap()["c1"].0;
    leases.arm("c1", Duration::from_secs(3600), true, async {});
    let armed = token(&leases);
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    leases.arm("c1", Duration::ZERO, false, async move {
        let _ = tx.send(());
    });
    assert_eq!(token(&leases), armed);
    // (the end that was not armed is dropped)
    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    ));
    leases.arm("c2", Duration::from_secs(3600), false, async {});
    assert!(leases.armed.lock().unwrap().contains_key("c2"));
    leases.cancel("c1");
    leases.cancel("c2");
}

/// A container record "c1" named `leased` (of an image "i").
async fn insert_leased(state: &AppState) {
    velarx_db::testing::insert_container(
        &state.db,
        &velarx_db::ContainerRecord {
            name: Some("leased".into()),
            config: serde_json::to_string(&velarx_runtime::container::ContainerConfig {
                id: "c1".into(),
                ..Default::default()
            })
            .unwrap(),
            ..velarx_db::testing::container("c1", "i")
        },
    )
    .await;
}

/// The leases of the pauses survive a database that cannot be read: at
/// the start of the engine (which goes on) they are read and armed again
/// at the next change of the database, and a lease whose end cannot be
/// read stays recorded for another try.
#[tokio::test]
async fn leases_that_cannot_be_read_are_read_again_at_the_next_change() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let state = engine.state.clone();
    insert_leased(&state).await;
    let until = now_ms() + 3_600_000;
    state.db.set_pause_lease("c1", Some(until)).await.unwrap();
    // (a database that fails the reads of the leases)
    let rename = |from: &'static str, to: &'static str| {
        state.db.conn().call(move |c| {
            c.execute(&format!("ALTER TABLE {from} RENAME TO {to}"), [])?;
            Ok(())
        })
    };
    rename("container_ext", "hidden").await.unwrap();
    let ended = podman::container_end_pause_lease(&state, "c1", until)
        .await
        .unwrap();
    assert!(
        matches!(ended, podman::LeaseEnd::Unrecorded(_)),
        "{ended:?}"
    );
    let waiting = engine
        .rearm_pause_leases()
        .await
        .expect("a wait for a change");
    assert!(engine.leases.armed.lock().unwrap().is_empty());
    rename("hidden", "container_ext").await.unwrap();
    state
        .db
        .update_container_state("c1", RecordState::Created, None, None, None, None)
        .await
        .unwrap();
    waiting.await.unwrap();
    assert!(engine.leases.armed.lock().unwrap().contains_key("c1"));
    assert_eq!(
        state.container_service.pause_lease("c1").await.unwrap(),
        Some(until)
    );
    engine.leases.cancel("c1");
}

/// The removal of a container cancels the lease of its pause (its
/// timer, and the engine's hold for it).
#[tokio::test]
async fn a_removed_container_takes_its_lease_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let state = engine.state.clone();
    insert_leased(&state).await;
    let leases = engine.leases.clone();
    leases.arm("c1", std::time::Duration::from_secs(3600), true, async {});
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let socket = dir.path().join("engine.sock");
            serve(&socket, engine);
            let mut conn = connect_checked(&socket).await.unwrap();
            let removed = conn
                .container_remove("leased", true, false, false, false, None)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(removed.removed.len(), 1);
        })
        .await;
    assert!(leases.armed.lock().unwrap().is_empty());
}
