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
    use crate::driver::{Rest, Words};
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
}
