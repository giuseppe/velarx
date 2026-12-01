// SPDX-License-Identifier: Apache-2.0
//! What every network driver does, whether it runs in the process or is
//! served on a socket (`remote`): a suite the tests of a driver run against
//! it (`test-support`).
//!
//! The suite holds a driver to the contract of [`NetDriver`]: its words do
//! not change from one call to the next; an attachment is made and undone;
//! a detach is repeatable (the engine and the monitor of a container may
//! both make it), also of an attachment that was never made and in a
//! namespace that is gone, and the attachment can be made again after it.
//! What a driver made in the namespace is the caller's to check.

use crate::bridge::NetnsFate;
use crate::driver::{detach, Attachment, NetDriver};
use std::path::Path;

/// Run the suite on DRIVER, whose attachment A is made in the network
/// namespace NETNS.  A panic names the step that broke the contract.
pub fn check(driver: &dyn NetDriver, netns: &Path, a: &Attachment) {
    let words = driver.words().expect("the words");
    assert_eq!(
        driver.words().expect("the words again"),
        words,
        "the words change"
    );

    // An attachment that was never made is detached
    let never = Attachment {
        container: format!("{}-never", a.container),
        ..a.clone()
    };
    detach(driver, Some(netns), &never, NetnsFate::Stays).expect("detach of one never attached");

    // Made, undone, undone again
    driver.attach(netns, a).expect("attach");
    detach(driver, Some(netns), a, NetnsFate::Stays).expect("detach");
    detach(driver, Some(netns), a, NetnsFate::Stays).expect("detach again");

    // Made again after its detach, undone with its namespace gone
    driver.attach(netns, a).expect("attach after a detach");
    detach(driver, None, a, NetnsFate::Released).expect("detach without the namespace");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::{attach_all, detach_all, Attached, Rest, Words};
    use crate::error::{NetworkError, NetworkResult};
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    /// A driver that keeps the attachments it made, and refuses to make
    /// one twice.
    #[derive(Clone, Default)]
    struct Ledger(Arc<Mutex<BTreeSet<String>>>);

    impl NetDriver for Ledger {
        fn words(&self) -> NetworkResult<Words> {
            Ok(Words {
                ports: true,
                ..Words::default()
            })
        }

        fn attach(&self, netns: &Path, a: &Attachment) -> NetworkResult<()> {
            std::fs::File::open(netns)?;
            if !self.0.lock().unwrap().insert(a.container.clone()) {
                return Err(NetworkError::AlreadyConnected);
            }
            Ok(())
        }

        fn begin_detach(
            &self,
            _netns: Option<&Path>,
            a: &Attachment,
            _fate: NetnsFate,
        ) -> NetworkResult<Rest> {
            let (made, id) = (Arc::clone(&self.0), a.container.clone());
            Ok(Box::new(move || {
                made.lock().unwrap().remove(&id);
                Ok(())
            }))
        }
    }

    fn attachment() -> Attachment {
        Attachment {
            container: "c1".into(),
            name: "web".into(),
            ifname: "eth0".into(),
            ip: Some("10.0.0.2".parse().unwrap()),
            ip6: None,
            mac: None,
            aliases: vec!["www".into()],
            ports: vec![velarx_wire::addr::PortSpec::parse("8080:80/tcp").unwrap()],
            default_route: true,
        }
    }

    const NETNS: &str = "/proc/self/ns/net";

    #[test]
    fn a_driver_in_the_process_keeps_the_contract() {
        let ledger = Ledger::default();
        check(&ledger, Path::new(NETNS), &attachment());
        assert!(ledger.0.lock().unwrap().is_empty());
    }

    /// The same driver served on a socket, through the client the engine
    /// uses: the attachment crosses whole, the namespace as a descriptor.
    #[test]
    fn the_same_driver_on_a_socket_keeps_the_contract() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("ledger.sock");
        let ledger = Ledger::default();
        crate::remote::testing::serve(&socket, Box::new(ledger.clone())).unwrap();
        let remote = crate::remote::Remote::new("ledger", &socket, "net");
        check(&remote, Path::new(NETNS), &attachment());
        assert!(ledger.0.lock().unwrap().is_empty());
        assert_eq!(remote.words().unwrap(), ledger.words().unwrap());
    }

    /// A driver that fails on demand: its `attach` (it leaves nothing),
    /// the beginning of its detach, or the rest of it.
    struct Faulty {
        ledger: Ledger,
        attach: bool,
        begin: bool,
        rest: bool,
    }

    impl Faulty {
        fn ok(ledger: &Ledger) -> Self {
            Self {
                ledger: ledger.clone(),
                attach: false,
                begin: false,
                rest: false,
            }
        }
    }

    fn broken(what: &str) -> NetworkError {
        NetworkError::Driver {
            driver: "faulty".into(),
            reason: what.into(),
        }
    }

    impl NetDriver for Faulty {
        fn words(&self) -> NetworkResult<Words> {
            self.ledger.words()
        }

        fn attach(&self, netns: &Path, a: &Attachment) -> NetworkResult<()> {
            if self.attach {
                return Err(broken("attach"));
            }
            self.ledger.attach(netns, a)
        }

        fn begin_detach(
            &self,
            netns: Option<&Path>,
            a: &Attachment,
            fate: NetnsFate,
        ) -> NetworkResult<Rest> {
            if self.begin {
                return Err(broken("begin"));
            }
            let rest = self.ledger.begin_detach(netns, a, fate)?;
            if self.rest {
                // (what the driver made stays: its rest failed)
                return Ok(Box::new(|| Err(broken("rest"))));
            }
            Ok(rest)
        }
    }

    /// Three attachments, container c0, c1, c2, on the drivers made by
    /// MAKE.
    fn three(make: impl Fn(usize) -> Box<dyn NetDriver>) -> Vec<Attached> {
        (0..3)
            .map(|i| Attached {
                driver: make(i),
                at: Attachment {
                    container: format!("c{i}"),
                    ..attachment()
                },
            })
            .collect()
    }

    fn made(ledger: &Ledger) -> Vec<String> {
        ledger.0.lock().unwrap().iter().cloned().collect()
    }

    /// Whichever attachment fails, the ones before it are detached, the
    /// ones after it are not tried, and the error is the failure's.
    #[test]
    fn attach_all_undoes_the_earlier_attachments_when_one_fails() {
        for failing in 0..3 {
            let ledger = Ledger::default();
            let all = three(|i| {
                Box::new(Faulty {
                    attach: i == failing,
                    ..Faulty::ok(&ledger)
                })
            });
            let e = attach_all(Path::new(NETNS), &all).unwrap_err();
            assert!(e.to_string().contains("attach"), "failing {failing}: {e}");
            assert!(made(&ledger).is_empty(), "failing {failing}: left over");
        }
    }

    /// The undo is itself a detach of every one: an earlier attachment
    /// whose detach fails does not keep the others attached.
    #[test]
    fn the_undo_of_attach_all_goes_on_after_an_error() {
        for broken_one in [0, 1] {
            let ledger = Ledger::default();
            let all = three(|i| {
                Box::new(Faulty {
                    attach: i == 2,
                    begin: i == broken_one,
                    ..Faulty::ok(&ledger)
                })
            });
            attach_all(Path::new(NETNS), &all).unwrap_err();
            let left = made(&ledger);
            let other = format!("c{}", 1 - broken_one);
            assert!(!left.contains(&other), "{other} still attached: {left:?}");
        }
    }

    /// An error of one driver, in its `begin_detach` or in its rest, does
    /// not skip the others, and is the result.
    #[test]
    fn detach_all_tries_every_driver_after_an_error() {
        for at in 0..3 {
            for (begin, rest) in [(true, false), (false, true)] {
                let ledger = Ledger::default();
                let all = three(|i| {
                    Box::new(Faulty {
                        begin: begin && i == at,
                        rest: rest && i == at,
                        ..Faulty::ok(&ledger)
                    })
                });
                // (made with healthy drivers, as an engine did)
                for a in &all {
                    ledger.attach(Path::new(NETNS), &a.at).unwrap();
                }
                let e = detach_all(Some(Path::new(NETNS)), &all, NetnsFate::Stays).unwrap_err();
                assert!(e.to_string().contains(if begin { "begin" } else { "rest" }));
                let mut left = made(&ledger);
                left.sort();
                // a failed begin leaves its attachment, a failed rest too
                assert_eq!(left, [format!("c{at}")], "begin {begin} at {at}");
            }
        }
    }

    /// Several errors: all are tried, the result is an error.
    #[test]
    fn detach_all_with_every_driver_failing_still_fails() {
        let ledger = Ledger::default();
        let all = three(|i| {
            Box::new(Faulty {
                begin: i == 0,
                rest: i == 1,
                ..Faulty::ok(&ledger)
            })
        });
        for a in &all {
            ledger.attach(Path::new(NETNS), &a.at).unwrap();
        }
        detach_all(None, &all, NetnsFate::Released).unwrap_err();
        assert_eq!(made(&ledger), ["c0", "c1"]);
    }

    /// A driver process that answers `GetInfo` and dies on the next call
    /// of its connection, or is not there at all.
    fn dying(socket: &Path) {
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut conn = velarx_wire::varlink::Conn::from_stream(stream);
                if let Some(reply) = crate::remote::testing::answer(
                    &Ledger::default(),
                    &crate::remote::Prepared::default(),
                    &mut conn,
                ) {
                    let _ = conn.send(&reply, &[]);
                }
                let _ = conn.message();
                // (the connection is dropped, the call unanswered)
            }
        });
    }

    #[test]
    fn a_driver_that_dies_in_a_call_is_an_error_not_a_hang() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("dying.sock");
        dying(&socket);
        let remote = crate::remote::Remote::new("dying", &socket, "net");
        let begun = std::time::Instant::now();
        let a = attachment();
        remote.attach(Path::new(NETNS), &a).unwrap_err();
        // (its detach is the same call)
        detach(&remote, Some(Path::new(NETNS)), &a, NetnsFate::Stays).unwrap_err();
        remote.prepare(&a, &[], &[]).unwrap_err();
        assert!(begun.elapsed() < std::time::Duration::from_secs(10));

        // no process on the socket at all
        let gone = crate::remote::Remote::new("gone", &dir.path().join("none.sock"), "net");
        gone.words().unwrap_err();
        gone.attach(Path::new(NETNS), &a).unwrap_err();
    }

    /// The same, in the middle of `attach_all`: the attachments made
    /// before are undone through their own (live) driver.
    #[test]
    fn attach_all_undoes_through_a_driver_that_then_dies() {
        let dir = tempfile::tempdir().unwrap();
        let (live, dead) = (dir.path().join("live.sock"), dir.path().join("dead.sock"));
        let ledger = Ledger::default();
        crate::remote::testing::serve(&live, Box::new(ledger.clone())).unwrap();
        dying(&dead);
        let all = three(|i| {
            let socket = if i == 2 { &dead } else { &live };
            Box::new(crate::remote::Remote::new("d", socket, "net"))
        });
        attach_all(Path::new(NETNS), &all).unwrap_err();
        assert!(made(&ledger).is_empty());
    }
}
