// SPDX-License-Identifier: Apache-2.0
//! The attach and exec sessions.

use super::*;

/// A session is named by the name its first reply gave, while it is
/// listed: an unknown name is an error, a session that ended answers
/// with nothing left to do, a dropped one is gone.
#[tokio::test]
async fn a_session_is_told_by_its_name_while_it_is_listed() {
    use velarx_proto::stream::Control;
    let sessions = Arc::new(Sessions::default());
    let e = sessions.tell("nosuch", Control::Detach).await.unwrap_err();
    assert!(matches!(e, EngineError::InvalidArgument { .. }), "{e:?}");
    let opened = velarx_proto::engine::SessionOpened {
        session: "abc".into(),
        tty: false,
        stdin: true,
        stdout: true,
        stderr: true,
        logs: None,
        detach_keys: Vec::new(),
        keep_open: false,
    };
    let (out, _replies, controls) = velarx_proto::stream::out(opened, None);
    sessions.open.lock().unwrap().insert("abc".into(), controls);
    let listed = Listed(sessions.clone(), "abc".into());
    // (the engine end is gone: the session ended)
    drop(out);
    sessions.tell("abc", Control::CloseStdin).await.unwrap();
    drop(listed);
    let e = sessions.tell("abc", Control::Detach).await.unwrap_err();
    assert!(matches!(e, EngineError::InvalidArgument { .. }), "{e:?}");
}

/// A session list a panicking thread poisoned is still the list: the
/// end of a session does not panic in its drop.
#[test]
fn a_poisoned_session_list_is_still_used() {
    let sessions = Arc::new(Sessions::default());
    let held = sessions.clone();
    let _ = std::thread::spawn(move || {
        let _guard = held.open.lock().unwrap();
        panic!("poison");
    })
    .join();
    assert!(sessions.open.is_poisoned());
    drop(Listed(sessions.clone(), "abc".into()));
    assert!(sessions.open.locked().is_empty());
}

/// The streams of a process are the replies of a session the frontend
/// gets (and the log of an attach a pipe): the engine is busy while the
/// session lasts, and the session sees its client leave, idle or not.
#[tokio::test]
async fn a_session_is_replies_that_end_with_its_client() {
    use futures::StreamExt;
    use tokio::io::AsyncReadExt;
    use velarx_proto::stream::Event;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let activity = Activity::new(activation::Limits::default());
    engine.holds.served_by(&activity);
    let opened = |logs: bool| velarx_proto::engine::SessionOpened {
        session: String::new(),
        tty: false,
        stdin: true,
        stdout: true,
        stderr: true,
        logs: logs.then_some(0),
        detach_keys: Vec::new(),
        keep_open: false,
    };
    let mut replies = engine.open_session(opened(true), |out, log, busy| async move {
        let _busy = busy;
        use tokio::io::AsyncWriteExt;
        log.unwrap().write_all(b"log").await.unwrap();
        assert_eq!(out.event().await, Event::Gone);
    });
    let (first, mut fds) = replies.next().await.unwrap();
    let first = first.unwrap();
    let reply = first.parameters().unwrap();
    assert_eq!(reply.phase, SessionPhase::Accepted);
    assert!(reply.opened.as_ref().unwrap().logs.is_some());
    assert_eq!(fds.len(), 1, "the log");
    assert_eq!(activity.active(), 1);
    let mut log = Vec::new();
    tokio::net::unix::pipe::Receiver::from_owned_fd(fds.pop().unwrap())
        .unwrap()
        .read_to_end(&mut log)
        .await
        .unwrap();
    assert_eq!(log, b"log");
    // (the frontend closes the connection: the replies are dropped, and
    // the client is gone)
    drop(replies);
    tokio::time::timeout(std::time::Duration::from_secs(5), activity.wait_idle())
        .await
        .expect("the session outlived its client");
    let mut replies = engine.open_session(opened(false), |_, log, _| async move {
        assert!(log.is_none());
    });
    let (first, fds) = replies.next().await.unwrap();
    assert!(first
        .unwrap()
        .parameters()
        .unwrap()
        .opened
        .as_ref()
        .unwrap()
        .logs
        .is_none());
    assert!(fds.is_empty());
    // (the session ended without a word: the last reply says so)
    let (last, _) = replies.next().await.unwrap();
    assert_eq!(
        last.unwrap().parameters().unwrap().phase,
        SessionPhase::Ended
    );
}
