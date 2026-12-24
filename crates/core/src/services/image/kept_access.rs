// SPDX-License-Identifier: Apache-2.0
//! The credentials and certificates of the lazy fetches (`LazyFunnel`'s
//! access) kept across a restart of the engine, on no disk: one sealed
//! memory file with all of them, in the file descriptor store of the
//! service manager (`FDSTORE=1`), which passes it to the next start of the
//! service (`LISTEN_FDS`), and handed on by the engine itself when it
//! executes itself again (a reload).
//!
//! Each change writes a new file, named with the next number
//! ([`NAME_PREFIX`]`N`), stored before the one it replaces is taken out: a
//! start finds the last one whole, and takes the highest number when it is
//! passed several (the engine ended between the two).  One file holds every
//! repository: the store holds one of them, two for a moment, whatever the
//! number of repositories (`FileDescriptorStoreMax`).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use velarx_base::sync::Locked;
use velarx_registry::auth::RegistryAccess;

/// The names of the files of the access in the store: the prefix and the
/// number of the file.
pub const NAME_PREFIX: &str = "velarx-lazy-access.";

/// The largest file of the access read at a start.
const MAX_BYTES: u64 = 64 << 20;

/// A file of the access and its number.
pub struct StoredAccess {
    pub number: u64,
    pub fd: OwnedFd,
}

impl StoredAccess {
    /// Its name in the store of the service manager.
    pub fn name(&self) -> String {
        name_of(self.number)
    }

    /// The number of the file of the access named `name`; none for the name
    /// of another descriptor.
    pub fn number_of(name: &str) -> Option<u64> {
        let n = name.strip_prefix(NAME_PREFIX)?;
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        n.parse().ok()
    }

    /// The last of the files of the access a start was passed, by their
    /// names, and the names of the others, which are older.
    pub fn last_of(passed: Vec<(String, OwnedFd)>) -> (Option<Self>, Vec<String>) {
        let mut files: Vec<Self> = passed
            .into_iter()
            .filter_map(|(name, fd)| {
                Some(Self {
                    number: Self::number_of(&name)?,
                    fd,
                })
            })
            .collect();
        files.sort_by_key(|f| f.number);
        let last = files.pop();
        let older = files.iter().map(Self::name).collect();
        (last, older)
    }

    /// The access the file holds, by repository.
    fn read(&self) -> io::Result<BTreeMap<String, RegistryAccess>> {
        let file = std::fs::File::from(self.fd.try_clone()?);
        let bytes = velarx_base::sealed::read_sealed_whole(&file, MAX_BYTES).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the kept access {} {e}", self.name()),
            )
        })?;
        let bytes = zeroize::Zeroizing::new(bytes);
        // (the error of serde_json would quote what it could not read)
        serde_json::from_slice(&bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the kept access {} is not a map of access", self.name()),
            )
        })
    }
}

fn name_of(number: u64) -> String {
    format!("{NAME_PREFIX}{number}")
}

/// Where the engine keeps the access of the lazy fetches: the store of the
/// service manager of the notification socket, when there is one, and the
/// last file, which a reload hands on.
pub struct AccessStore {
    notify: Option<OsString>,
    /// The number of the last file, and the file while one is kept
    last: std::sync::Mutex<(u64, Option<OwnedFd>)>,
}

impl AccessStore {
    /// The store of the service manager of `notify` (none: no service
    /// manager keeps it), which has `passed` already (the last file a start
    /// was passed).
    pub fn new(notify: Option<OsString>, passed: Option<StoredAccess>) -> Self {
        let last = match passed {
            Some(f) => (f.number, Some(f.fd)),
            None => (0, None),
        };
        Self {
            notify: notify.filter(|n| !n.is_empty()),
            last: std::sync::Mutex::new(last),
        }
    }

    /// What the file the store was made with holds (empty without one).
    pub(super) fn restored(&self) -> io::Result<BTreeMap<String, RegistryAccess>> {
        let last = self.last.locked();
        let Some(fd) = &last.1 else {
            return Ok(BTreeMap::new());
        };
        StoredAccess {
            number: last.0,
            fd: fd.try_clone()?,
        }
        .read()
    }

    /// Keep `access` in place of what was kept: a new file, the old one taken
    /// out of the store; nothing when it is empty.
    pub(super) fn keep(&self, access: &BTreeMap<&str, &RegistryAccess>) -> io::Result<()> {
        let mut last = self.last.locked();
        let before = last.1.take().map(|_| name_of(last.0));
        let stored = if access.is_empty() {
            Ok(())
        } else {
            let bytes =
                zeroize::Zeroizing::new(serde_json::to_vec(access).map_err(io::Error::other)?);
            let fd = velarx_base::sealed::sealed_memory(&bytes)?;
            last.0 += 1;
            let stored = match &self.notify {
                Some(path) => velarx_wire::sdnotify::store_fd_to(
                    path.as_bytes(),
                    &name_of(last.0),
                    fd.as_fd(),
                ),
                None => Ok(()),
            };
            last.1 = Some(fd);
            stored
        };
        // (what it replaces is out of date, whether the new one was stored or
        // not)
        let removed = match (&self.notify, before) {
            (Some(path), Some(name)) => {
                velarx_wire::sdnotify::remove_stored_to(path.as_bytes(), &name)
            }
            _ => Ok(()),
        };
        stored
            .and(removed)
            .map_err(|e| io::Error::new(e.kind(), format!("the store of the service manager: {e}")))
    }

    /// The last file, for the engine that this one executes (a reload).
    pub fn passed_on(&self) -> io::Result<Option<StoredAccess>> {
        let last = self.last.locked();
        last.1
            .as_ref()
            .map(|fd| {
                Ok(StoredAccess {
                    number: last.0,
                    fd: fd.try_clone()?,
                })
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;
    use velarx_wire::sdnotify::receive_with_fds;

    fn access(user_password: &str) -> RegistryAccess {
        RegistryAccess {
            creds: Some(velarx_registry::Credentials::parse_creds(user_password).unwrap()),
            certs: Some(velarx_registry::certs::RawCerts {
                ca: vec!["-----BEGIN CERTIFICATE-----\nCA\n".into()],
                cert: Some("cert".into()),
                key: Some("key".into()),
            }),
            ..Default::default()
        }
    }

    fn json(access: &RegistryAccess) -> serde_json::Value {
        serde_json::to_value(access).unwrap()
    }

    #[test]
    fn the_names_say_the_number() {
        assert_eq!(StoredAccess::number_of("velarx-lazy-access.12"), Some(12));
        for other in [
            "velarx-lazy-access.",
            "velarx-lazy-access.-1",
            "velarx-lazy-access.1x",
            "velarx-own",
            "velarx-engine.socket",
        ] {
            assert_eq!(StoredAccess::number_of(other), None, "{other}");
        }
        let memfd = || velarx_base::sealed::sealed_memory(b"{}").unwrap();
        let (last, older) = StoredAccess::last_of(vec![
            ("velarx-lazy-access.9".into(), memfd()),
            ("velarx-lazy-access.10".into(), memfd()),
            ("velarx-lazy-access.2".into(), memfd()),
        ]);
        assert_eq!(last.unwrap().name(), "velarx-lazy-access.10");
        assert_eq!(older, ["velarx-lazy-access.2", "velarx-lazy-access.9"]);
        assert!(StoredAccess::last_of(Vec::new()).0.is_none());
    }

    /// What the manager is sent at each change, and what the next start
    /// reads of what it passes back.
    #[test]
    fn each_change_is_a_new_file_stored_before_the_old_one_goes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let manager = UnixDatagram::bind(&path).unwrap();
        let store = AccessStore::new(Some(path.clone().into()), None);
        assert!(store.restored().unwrap().is_empty());
        assert!(store.passed_on().unwrap().is_none());

        let (a, b) = (access("alice:first"), access("bob:second"));
        store
            .keep(&BTreeMap::from([("example.com/a", &a)]))
            .unwrap();
        let (state, fds) = receive_with_fds(&manager).unwrap();
        assert_eq!(state, "FDSTORE=1\nFDNAME=velarx-lazy-access.1\nFDPOLL=0");
        assert_eq!(fds.len(), 1);

        store
            .keep(&BTreeMap::from([
                ("example.com/a", &a),
                ("example.com/b", &b),
            ]))
            .unwrap();
        let (state, mut fds) = receive_with_fds(&manager).unwrap();
        assert_eq!(state, "FDSTORE=1\nFDNAME=velarx-lazy-access.2\nFDPOLL=0");
        let (removed, none) = receive_with_fds(&manager).unwrap();
        assert_eq!(removed, "FDSTOREREMOVE=1\nFDNAME=velarx-lazy-access.1");
        assert!(none.is_empty());

        // (the next start, passed what the manager kept)
        let next = AccessStore::new(
            None,
            Some(StoredAccess {
                number: 2,
                fd: fds.pop().unwrap(),
            }),
        );
        let restored = next.restored().unwrap();
        assert_eq!(restored.len(), 2);
        assert_eq!(json(&restored["example.com/a"]), json(&a));
        assert_eq!(json(&restored["example.com/b"]), json(&b));
        assert_eq!(next.passed_on().unwrap().unwrap().number, 2);

        // (nothing left to keep: the file goes, and the number goes on)
        store.keep(&BTreeMap::new()).unwrap();
        let (removed, _) = receive_with_fds(&manager).unwrap();
        assert_eq!(removed, "FDSTOREREMOVE=1\nFDNAME=velarx-lazy-access.2");
        assert!(store.passed_on().unwrap().is_none());
        store
            .keep(&BTreeMap::from([("example.com/a", &a)]))
            .unwrap();
        let (state, _) = receive_with_fds(&manager).unwrap();
        assert_eq!(state, "FDSTORE=1\nFDNAME=velarx-lazy-access.3\nFDPOLL=0");
    }

    /// Without a service manager the file is only the process's, for a
    /// reload.
    #[test]
    fn without_a_service_manager_a_reload_gets_it_all_the_same() {
        let store = AccessStore::new(None, None);
        let a = access("alice:first");
        store
            .keep(&BTreeMap::from([("example.com/a", &a)]))
            .unwrap();
        let passed = store.passed_on().unwrap().unwrap();
        let next = AccessStore::new(None, Some(passed));
        assert_eq!(json(&next.restored().unwrap()["example.com/a"]), json(&a));
    }

    /// A file that is not sealed, or not of the access, is refused, without
    /// what it holds in the error.
    #[test]
    fn a_file_that_is_not_the_access_is_refused() {
        let open = rustix::fs::memfd_create("x", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
        io::Write::write_all(&mut std::fs::File::from(open.try_clone().unwrap()), b"{}").unwrap();
        let store = AccessStore::new(
            None,
            Some(StoredAccess {
                number: 1,
                fd: open,
            }),
        );
        let e = store.restored().unwrap_err().to_string();
        assert!(
            e.contains("velarx-lazy-access.1") && e.contains("sealed"),
            "{e}"
        );

        let other = velarx_base::sealed::sealed_memory(b"[\"s3cr3t\"]").unwrap();
        let store = AccessStore::new(
            None,
            Some(StoredAccess {
                number: 1,
                fd: other,
            }),
        );
        let e = store.restored().unwrap_err().to_string();
        assert!(!e.contains("s3cr3t"), "{e}");
    }
}
