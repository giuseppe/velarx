// SPDX-License-Identifier: Apache-2.0
//! Stores in a process of their own (`[[store]] kind = "command"` and
//! `"socket"`): the engine reaches the example store (`examples/composefs-store.rs`,
//! velarx's composefs driver served as `org.velarx.Storage`) and its calls
//! are answered there.  What every call does is the conformance suite's,
//! over a socket (`composefs_conformance_tests::suite_over_a_socket`).

use crate::common::built_binary;
use std::os::fd::AsRawFd;
use velarx_config::Reach;
use velarx_core::storage_driver::{self, varlink::MAX_LAYERS, StorageDriver, Usage};

fn program() -> String {
    built_binary("composefs-store")
        .expect("no composefs-store next to the tests: cargo build --examples")
        .to_string_lossy()
        .into_owned()
}

/// What the engine sees of a store it reached, and calls on two connections
/// at once.
fn answers(store: &dyn StorageDriver) {
    assert_eq!(store.name(), "composefs");
    let c = store.capabilities();
    assert!(!c.lazy, "no lazy layers over the wire");
    assert_eq!(c.max_layers, Some(MAX_LAYERS));
    std::thread::scope(|s| {
        let calls: Vec<_> = (0..2).map(|_| s.spawn(|| store.usage().unwrap())).collect();
        for c in calls {
            assert_eq!(c.join().unwrap(), Usage::default());
        }
    });
    assert!(store.open_object("sha256:00", 1).is_err());
}

/// A `command` store is started for this process and ends with it.
#[test]
fn a_command_store_is_started_and_answers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let store = storage_driver::remote(&Reach::Command(vec![program(), root]), "mine")
        .unwrap()
        .0;
    answers(&*store);
    // (its drop waits for the process, which ends with its connections)
    drop(store);
    // a command that is no store is an error that says it
    let e = storage_driver::remote(&Reach::Command(vec!["/bin/true".into()]), "mine")
        .err()
        .expect("not a store")
        .to_string();
    assert!(e.contains("the store [\"/bin/true\"]"), "{e}");
}

/// A `socket` store runs as a service; the engine connects to it.
#[test]
fn a_socket_store_answers() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("store.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let mut cmd = std::process::Command::new(program());
    cmd.arg(dir.path());
    velarx_base::spawn::pass_fds(&mut cmd, listener.as_raw_fd(), Vec::new());
    let mut child = cmd.spawn().unwrap();
    drop(listener);
    let store = storage_driver::remote(&Reach::Socket(socket.clone()), "mine")
        .unwrap()
        .0;
    answers(&*store);
    // the store keeps several engines: another database is another tenant
    let theirs = storage_driver::remote(&Reach::Socket(socket.clone()), "theirs")
        .unwrap()
        .0;
    answers(&*theirs);
    store.usage().unwrap();
    drop(theirs);
    drop(store);
    storage_driver::remote(&Reach::Socket(socket), "mine").unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
}

/// The example store as a process the test can kill: its connection and
/// the process.
fn spawned(root: &std::path::Path) -> (std::os::unix::net::UnixStream, std::process::Child) {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut cmd = std::process::Command::new(program());
    cmd.arg(root);
    velarx_base::spawn::pass_fds(&mut cmd, theirs.as_raw_fd(), Vec::new());
    (ours, cmd.spawn().unwrap())
}

/// A store killed (SIGKILL) after a sync and before its engine recorded
/// what it put: nothing of it is lost for the engines that have it, the put
/// stays for its engine, and the next declaration of that engine takes what
/// it does not name.
#[test]
fn a_store_killed_after_a_sync_keeps_what_was_put_for_its_engine() {
    use velarx_graph::conformance::tenants::{holds, object_of, put_object, sweep};
    use velarx_graph::varlink::Remote;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (ours, mut child) = spawned(root);
    let a = Remote::on(ours, None, "a").unwrap();
    let committed = put_object(&a, b"committed");
    sweep(&a, &[&committed]);
    // (put and synced, the engine dies before its rows)
    let unrecorded = put_object(&a, b"put, not recorded");
    child.kill().unwrap();
    child.wait().unwrap();
    drop(a);
    // another engine, and a new process of the store
    let (ours, mut child) = spawned(root);
    let b = Remote::on(ours, None, "b").unwrap();
    let own = put_object(&b, b"the other engine");
    sweep(&b, &[&own]);
    assert!(holds(&b, &committed) && holds(&b, &unrecorded) && holds(&b, &own));
    assert_eq!(object_of(b"committed"), committed);
    // the first engine comes back and names what its rows name
    let (ours, mut child_a) = spawned(root);
    let a = Remote::on(ours, None, "a").unwrap();
    sweep(&a, &[&committed]);
    assert!(holds(&a, &committed) && holds(&a, &own));
    assert!(!holds(&a, &unrecorded), "what no engine names stayed");
    for c in [&mut child, &mut child_a] {
        c.kill().unwrap();
        c.wait().unwrap();
    }
}
