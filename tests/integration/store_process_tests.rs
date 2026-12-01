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
    let store = storage_driver::remote(&Reach::Command(vec![program(), root]), "mine").unwrap();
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
    let store = storage_driver::remote(&Reach::Socket(socket.clone()), "mine").unwrap();
    answers(&*store);
    // the store has one engine: the engine of another database is refused,
    // and the first still works
    let e = storage_driver::remote(&Reach::Socket(socket.clone()), "theirs")
        .err()
        .expect("a second engine")
        .to_string();
    assert!(e.contains("theirs") && e.contains("tenant"), "{e}");
    store.usage().unwrap();
    drop(store);
    storage_driver::remote(&Reach::Socket(socket), "mine").unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
}
