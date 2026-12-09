// SPDX-License-Identifier: Apache-2.0
//! The holds, the restart and the calls that keep the service busy.

use super::*;

/// The call that restarts the engine is counted though it makes the
/// engine refuse the others, and the refused hold ends kept open while it
/// stops are bounded.
#[tokio::test]
async fn restart_is_counted_and_late_holds_are_bounded() {
    let calls = Arc::new(Mutating::default());
    calls.refuse_new(true);
    let restart = calls.count_always();
    assert_eq!(calls.drain(std::time::Duration::from_millis(30)).await, 1);
    drop(restart);
    assert_eq!(calls.drain(std::time::Duration::from_millis(30)).await, 0);

    let mut late = Vec::new();
    let kept = (0..10)
        .filter(|_| {
            let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
            keep_late(&mut late, a, 4)
        })
        .count();
    assert_eq!((kept, late.len()), (4, 4));
}

/// A restart waits for the calls that change something and refuses new
/// ones; a read does not hold it.
#[tokio::test]
async fn a_restart_waits_for_the_calls_that_change_something() {
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let calls = engine.mutating();
    let release = Arc::new(tokio::sync::Notify::new());
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let slow = engine.run_fut({
        let release = release.clone();
        async move {
            started_tx.send(()).unwrap();
            release.notified().await;
            7
        }
    });
    started_rx.await.unwrap();
    // a read that lasts: not waited for
    let _read = engine.api_cancelled(ErrorKind::None, |_| async {
        std::future::pending::<crate::api::podman::error::ApiResult<()>>().await
    });
    calls.refuse_new(true);
    let draining = tokio::spawn({
        let calls = calls.clone();
        async move { calls.drain(Duration::from_secs(60)).await }
    });
    // (refused as soon as the drain started)
    let refused = loop {
        match engine.run_fut(async { 1 }).await {
            Err(e) => break e,
            Ok(_) => tokio::task::yield_now().await,
        }
    };
    assert!(format!("{refused:?}").contains("restarting"), "{refused:?}");
    assert!(!draining.is_finished());
    release.notify_one();
    assert_eq!(slow.await.unwrap(), 7);
    assert_eq!(draining.await.unwrap(), 0);
    let late = Arc::new(Mutating::default());
    let held = late.enter(None).unwrap();
    assert_eq!(late.drain(Duration::from_millis(30)).await, 1, "the limit");
    drop(held);
}

/// `Restart` is answered when the engine takes no connection any more:
/// a client that connects after the answer waits for the engine that
/// follows, it is not served (and cut) by this one, the connection of
/// the call ends once answered; and a call that changes something is
/// refused with the reason.
/// Once a stopped service has ended, its thread holds nothing of the
/// engine: the descriptors of the state are closed before a restart
/// places the ones it passes on (a close there after the placing took
/// away a hold of another frontend).
#[tokio::test]
async fn a_stopped_service_has_let_its_engine_go() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let state = engine.state.clone();
    let held = Arc::strong_count(&state);
    let listener = std::os::unix::net::UnixListener::bind(dir.path().join("engine.sock")).unwrap();
    let mut server = spawn(engine, listener, None).unwrap();
    server.stop();
    server.ended().await;
    assert_eq!(Arc::strong_count(&state), held - 1);
}

#[tokio::test]
async fn restart_is_answered_when_the_engine_takes_no_connection() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let activity = Activity::new(activation::Limits::default());
    engine.holds.served_by(&activity);
    let calls = engine.mutating();
    let restart = engine.state.server_service.restart_signal();
    let asked = restart.notified();
    tokio::pin!(asked);
    asked.as_mut().enable();
    tokio::task::LocalSet::new()
        .run_until(async {
            let socket = dir.path().join("engine.sock");
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            // (the socket stays open for the engine that follows)
            let _kept = listener.try_clone().unwrap();
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::UnixListener::from_std(listener).unwrap();
            tokio::task::spawn_local(activation::serve_varlink_on(
                listener,
                None,
                |_| true,
                activity.clone(),
                "engine test",
                engine.clone(),
            ));
            let mut conn = connect_checked(&socket).await.unwrap();
            assert!(activity.accepting());
            let answer = conn.restart(Some(true)).await.unwrap().unwrap();
            assert!(answer.restarted);
            // (answered: the listener is closed)
            assert!(!activity.accepting());
            asked.await;
            let waiting = tokio::net::UnixStream::connect(&socket).await.unwrap();
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            // (the connection of the call ends once answered: the next
            // call of its client goes to the engine that follows)
            tokio::time::timeout(std::time::Duration::from_secs(10), activity.wait_idle())
                .await
                .expect("no connection is served");
            assert!(!velarx_sys::fd::peer_silent(conn.read().read_half()));
            drop(waiting);
            let refused = engine.run_fut(async { 1 }).await.unwrap_err();
            assert!(
                format!("{refused:?}").contains(velarx_proto::RESTARTING),
                "{refused:?}"
            );
            assert_eq!(calls.drain(std::time::Duration::from_secs(5)).await, 0);
        })
        .await;
}

/// A restart is asked before the engine stops accepting connections:
/// the daemon that sees the service stop finds it asked.
#[tokio::test]
async fn a_restart_is_asked_before_the_service_stops_accepting() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    // (an activity nothing serves: it never stops accepting)
    let activity = Activity::new(activation::Limits::default());
    engine.holds.served_by(&activity);
    for upgraded in [false, true] {
        let asked = engine.state.server_service.restart_signal();
        let asked = asked.notified();
        tokio::pin!(asked);
        asked.as_mut().enable();
        let restarting = tokio::spawn({
            let engine = engine.clone();
            async move { engine.restart_now(upgraded).await }
        });
        asked.await;
        assert!(activity.accepting(), "asked while it accepts still");
        assert!(!restarting.is_finished());
        restarting.abort();
    }
    assert!(engine.state.server_service.upgrading());
}

/// A call that changes something keeps the engine from leaving idle
/// while its work goes on after its client went away.
#[tokio::test]
async fn a_call_that_changes_something_keeps_the_service_busy() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let activity = Activity::new(activation::Limits::default());
    engine.holds.served_by(&activity);
    let release = Arc::new(tokio::sync::Notify::new());
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let slow = engine.run_fut({
        let release = release.clone();
        async move {
            started_tx.send(()).unwrap();
            release.notified().await;
        }
    });
    started_rx.await.unwrap();
    assert_eq!(activity.active(), 1);
    release.notify_one();
    slow.await.unwrap();
    assert_eq!(
        engine
            .mutating()
            .drain(std::time::Duration::from_secs(5))
            .await,
        0
    );
    assert_eq!(activity.active(), 0);
}

/// A hold the stopping engine refuses comes with the means to wait for
/// the engine to have exited: its end of the hold stays open until the
/// process ends, and hangs up with it.
#[tokio::test]
async fn a_stopping_engine_says_when_it_has_exited() {
    use std::os::fd::AsFd;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let holds = engine.holds.clone();
    tokio::task::LocalSet::new()
        .run_until(async {
            let socket = dir.path().join("engine.sock");
            serve(&socket, engine);
            holds.none().await;
            let Err(connect::ConnectError::Stopping { gone }) = connect::hold(&socket).await else {
                panic!("a stopping engine takes no hold");
            };
            let hung_up = |s: &std::os::unix::net::UnixStream| {
                let mut fds = [rustix::event::PollFd::new(s, rustix::event::PollFlags::IN)];
                rustix::event::poll(&mut fds, Some(&rustix::time::Timespec::default())).unwrap();
                !fds[0].revents().is_empty()
            };
            let _ = gone.as_fd();
            assert!(!hung_up(&gone), "the engine has not exited");
            // (the exit of the process closes what the engine holds)
            LATE.lock().unwrap().clear();
            let waited = tokio::task::spawn_blocking(move || connect::wait_gone(&gone));
            tokio::time::timeout(std::time::Duration::from_secs(10), waited)
                .await
                .expect("the wait ends with the engine")
                .unwrap();
        })
        .await;
}

fn spare() -> OwnedFd {
    rustix::fs::open(
        "/dev/null",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap()
}

/// Once the engine decided to stop (no hold left), it takes no more
/// holds: a frontend that comes then starts an engine of its own.
#[tokio::test]
async fn no_hold_once_the_engine_stops() {
    let holds = Holds::default();
    let hold = holds.add(spare()).unwrap();
    let waiting = tokio::spawn({
        let holds = holds.clone();
        async move { holds.none().await }
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    // a second one while the first holds is taken
    let second = holds.add(spare()).unwrap();
    drop(hold);
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    drop(second);
    tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(holds.add(spare()).err(), Some(NoHold::Stopping));
    assert_eq!(holds.count(), 0);
}

/// A hold keeps the service busy: an engine that leaves when idle does
/// not while a frontend holds it.
#[test]
fn a_hold_keeps_the_service_busy() {
    let holds = Holds::default();
    let activity = Activity::new(activation::Limits::default());
    holds.served_by(&activity);
    let hold = holds.add(spare()).unwrap();
    assert_eq!(activity.active(), 1);
    drop(hold);
    assert_eq!(activity.active(), 0);
}

/// A frontend that finds the engine already there holds it: it counts
/// while the socket the call carried is open, and no more.
#[tokio::test]
async fn a_hold_counts_while_its_socket_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let holds = engine.holds.clone();
    tokio::task::LocalSet::new()
        .run_until(async {
            let socket = dir.path().join("engine.sock");
            serve(&socket, engine);
            assert_eq!(holds.count(), 0);
            let first = connect::hold(&socket).await.unwrap();
            let second = connect::hold(&socket).await.unwrap();
            assert_eq!(holds.count(), 2);
            drop(first);
            tokio::time::timeout(std::time::Duration::from_secs(5), holds.wait_count(1))
                .await
                .expect("a closed hold is released");
            // none() returns once the last is gone
            let waiting = tokio::spawn({
                let holds = holds.clone();
                async move { holds.none().await }
            });
            tokio::task::yield_now().await;
            assert!(!waiting.is_finished());
            drop(second);
            tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
                .await
                .expect("none() returns when the last hold is gone")
                .unwrap();
            assert_eq!(holds.count(), 0);
        })
        .await;
}

/// Only a connected unix stream socket of a trusted peer is taken as a
/// hold from the environment of a restart.
#[test]
fn only_connected_unix_stream_sockets_are_holds() {
    use std::os::fd::AsFd;
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(is_hold_socket(a.as_fd()));
    let (d, _e) = std::os::unix::net::UnixDatagram::pair().unwrap();
    assert!(!is_hold_socket(d.as_fd()));
    let dir = tempfile::tempdir().unwrap();
    let l = std::os::unix::net::UnixListener::bind(dir.path().join("s")).unwrap();
    assert!(!is_hold_socket(l.as_fd()));
    let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let c = std::net::TcpStream::connect(t.local_addr().unwrap()).unwrap();
    assert!(!is_hold_socket(c.as_fd()));
    assert!(!is_hold_socket(spare().as_fd()));
}

/// A restart of the engine passes its holds on: the copies of their
/// ends hold the new process for as long as the frontends do.
#[tokio::test]
async fn the_holds_go_on_in_the_next_process() {
    let before = Holds::default();
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    before.watch(theirs.into()).unwrap();
    let kept = before.fds().unwrap();
    assert_eq!(kept.len(), 1);
    let after = Holds::default();
    for fd in kept {
        after.adopt(fd);
    }
    assert_eq!(after.count(), 1);
    drop(ours);
    tokio::time::timeout(std::time::Duration::from_secs(5), after.none())
        .await
        .expect("a hold ends with its frontend");
    assert_eq!(after.count(), 0);
}
