// SPDX-License-Identifier: Apache-2.0
//! The network namespace of a container, held by a descriptor.
//!
//! Nothing is pinned for it: not by a mount, not by a file.  The engine
//! makes the namespace and holds its descriptor while it sets the network
//! up ([`Netns`]); the monitor of the container inherits one and holds it
//! as long as the container lives, and the runtime joins it by the path of
//! that descriptor in the monitor (`velarx_nsid::path_in`).  When the last
//! descriptor and the last process in it are gone, the kernel destroys the
//! namespace and the links in it.  What is recorded is who it is (the
//! namespaces tables of the store, one scope per container,
//! [`velarx_nsid::store::container_scope`]) and which processes hold it.
//!
//! A process that holds none opens it again through a holder that lives, as
//! the descriptor recorded for it (`/proc/PID/fd/N`), or, for root, by the
//! handle of the namespace (`open_by_handle_at`: the kernel answers `ESTALE`
//! to everyone else, a rootless process included).  What it opens is compared
//! with the recorded identity.  The namespace of the process of a container is
//! not looked at: the container may have left it (`unshare`).

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use velarx_nsid::store;
use velarx_nsid::{Holder, Kind, NamespaceId};

/// A network namespace open in this process.  Cloned, it is the same
/// descriptor; the namespace is let go with the last clone.
#[derive(Clone)]
pub struct Netns(Arc<OwnedFd>);

impl Netns {
    /// A new network namespace with its loopback up, made by a thread that
    /// leaves it again (the caller and its other threads stay where they
    /// are).
    pub fn create() -> io::Result<Self> {
        std::thread::spawn(|| -> io::Result<Netns> {
            velarx_sys::ns::unshare(rustix::thread::UnshareFlags::NEWNET).map_err(|e| {
                io::Error::new(e.kind(), format!("create a network namespace: {e}"))
            })?;
            let mut nl = crate::netlink::Netlink::open()?;
            let lo = nl.link_index("lo")?;
            if lo > 0 {
                nl.link_up(lo)?;
            }
            Ok(Netns::from(velarx_nsid::open_file(
                "/proc/thread-self/ns/net",
            )?))
        })
        .join()
        .map_err(|_| io::Error::other("the network namespace thread panicked"))?
    }

    /// The network namespace of process `pid`.
    pub fn of_process(pid: i32) -> io::Result<Self> {
        velarx_nsid::open_of(&pid.to_string(), Kind::Net).map(Self::from)
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// The descriptor, for what is passed on (the monitor).
    pub fn shared(&self) -> Arc<OwnedFd> {
        self.0.clone()
    }

    /// Which namespace it is.
    pub fn id(&self) -> io::Result<NamespaceId> {
        velarx_nsid::id_of(self.0.as_fd())
    }

    /// The path that opens it in this process and in the processes it
    /// starts (the plugins of CNI, pasta): `/proc/PID/fd/N`.  Valid while
    /// this process keeps the descriptor.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(velarx_nsid::path_in(std::process::id(), self.0.as_raw_fd()))
    }

    /// Another descriptor of the same namespace.
    pub fn duplicate(&self) -> io::Result<OwnedFd> {
        self.0.try_clone()
    }
}

impl From<OwnedFd> for Netns {
    fn from(fd: OwnedFd) -> Self {
        Self(Arc::new(fd))
    }
}

/// The records of the namespaces of the containers and of the pods: the
/// namespaces tables of the store.
#[derive(Clone)]
pub struct Records {
    db: PathBuf,
    boot_id: Option<String>,
    /// The connection, opened by the first call: a list of pods asks for
    /// each of them
    conn: Arc<std::sync::Mutex<Option<store::Opened>>>,
}

impl Records {
    /// The records of the store whose database is `db`.
    pub fn new(db: &Path) -> Self {
        Self {
            db: db.to_path_buf(),
            boot_id: velarx_nsid::store::boot_id().ok(),
            conn: Arc::default(),
        }
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection, &str) -> rusqlite::Result<T>,
    ) -> io::Result<T> {
        let boot = self
            .boot_id
            .as_deref()
            .ok_or_else(|| io::Error::other("the boot id is not known"))?;
        let mut open = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if open.is_none() {
            *open = Some(store::open(&self.db)?);
        }
        let conn = open.as_ref().expect("opened above");
        f(conn, boot).map_err(io::Error::other)
    }

    /// The namespace of container `id` is `ns`; the holders it had are
    /// not its holders.
    pub fn record(&self, id: &str, ns: &NamespaceId) -> io::Result<()> {
        let scope = store::container_scope(id);
        self.with(|c, boot| {
            store::in_transaction(c, |c| {
                store::clear_holders(c, boot, &scope)?;
                store::store(c, boot, &scope, Kind::Net, ns)
            })
        })
    }

    /// Process `pid` keeps the namespace of container `id` as its descriptor
    /// `fd`.
    pub fn add_holder(&self, id: &str, pid: i32, fd: i32, role: &str) -> io::Result<()> {
        let scope = store::container_scope(id);
        let Some(start) = velarx_nsid::start_time(pid) else {
            return Ok(());
        };
        let holder = Holder {
            pid,
            start,
            role: role.to_string(),
        };
        self.with(|c, boot| store::add_held(c, boot, &scope, &holder, Kind::Net, fd))
    }

    /// What is recorded of the namespace of container `id`.
    pub fn load(&self, id: &str) -> io::Result<velarx_nsid::Stored> {
        let scope = store::container_scope(id);
        self.with(|c, boot| store::load(c, boot, &scope))
    }

    /// Forget the namespace of container `id`: it is gone (or is not the
    /// container's any more).
    pub fn forget(&self, id: &str) -> io::Result<()> {
        let scope = store::container_scope(id);
        self.with(|c, boot| store::drop_scope(c, boot, &scope))
    }

    /// Whether a namespace of container `id` is recorded.
    pub fn exists(&self, id: &str) -> bool {
        self.load(id)
            .is_ok_and(|s| s.namespace(Kind::Net).is_some())
    }

    /// The descriptor of the holder of the namespace of container `id`, as
    /// the path that opens it for as long as that holder lives: one that
    /// opens the recorded namespace now.
    pub fn held_path(&self, id: &str, role: &str) -> Option<PathBuf> {
        let scope = store::container_scope(id);
        let (stored, held) = self
            .with(|c, boot| {
                Ok((
                    store::load(c, boot, &scope)?,
                    store::held(c, boot, &scope, Kind::Net)?,
                ))
            })
            .ok()?;
        let recorded = stored.namespace(Kind::Net)?;
        held.into_iter()
            .filter(|(pid, _)| {
                stored
                    .holders
                    .iter()
                    .any(|h| h.pid == *pid && h.role == role)
            })
            .map(|(pid, fd)| velarx_nsid::path_in(pid as u32, fd))
            .find(|path| {
                velarx_nsid::open_held(path)
                    .and_then(|fd| velarx_nsid::id_of(fd.as_fd()))
                    .is_ok_and(|got| got.is_same(recorded))
            })
            .map(PathBuf::from)
    }

    /// The namespace of container `id`, opened again: as the descriptor a
    /// holder keeps it as, else by its handle (root), else through one of
    /// `pids` that lives in it (the first process of a container whose
    /// monitor died: a rootless process opens no handle).  Only the recorded
    /// namespace: a pid used again since is in another.  `None` when nothing
    /// the record names is there any more.
    pub fn open(&self, id: &str, pids: &[i32]) -> Option<Netns> {
        let scope = store::container_scope(id);
        self.with(|c, boot| {
            if let Some(fd) = store::reopen(c, boot, &scope, Kind::Net)? {
                return Ok(Some(fd));
            }
            let Some(recorded) = store::load(c, boot, &scope)?.namespace(Kind::Net).cloned() else {
                return Ok(None);
            };
            Ok(pids.iter().find_map(|pid| {
                velarx_nsid::open_of(&pid.to_string(), Kind::Net)
                    .ok()
                    .filter(|fd| velarx_nsid::id_of(fd.as_fd()).is_ok_and(|o| o.is_same(&recorded)))
            }))
        })
        .ok()
        .flatten()
        .map(Netns::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mine() -> NamespaceId {
        velarx_nsid::own(Kind::Net).unwrap()
    }

    /// A new namespace is its own, with its descriptor named by a path that
    /// opens it in this process, and it lasts as long as one clone does.
    #[test]
    fn a_new_namespace_is_held_by_its_descriptor() {
        velarx_base::testing::in_child(|| {
            // (rootless, in a user namespace of its own: the child process
            // is the only one it changes)
            if !rustix::process::geteuid().is_root() {
                velarx_sys::namespace::unshare_user_mapped_to_root(
                    rustix::thread::UnshareFlags::empty(),
                )
                .unwrap();
            }
            let ns = Netns::create().unwrap();
            let id = ns.id().unwrap();
            assert!(!id.is_same(&mine()), "the namespace of the process");
            let path = ns.path();
            let opened = velarx_nsid::open_file(&path.to_string_lossy()).unwrap();
            assert!(velarx_nsid::id_of(opened.as_fd()).unwrap().is_same(&id));
            let clone = ns.clone();
            drop(ns);
            assert!(clone.path().exists());
            assert!(clone.duplicate().is_ok());
        });
    }

    #[test]
    fn the_namespace_of_a_process_is_its_own() {
        let ns = Netns::of_process(std::process::id() as i32).unwrap();
        assert!(ns.id().unwrap().is_same(&mine()));
        assert!(Netns::of_process(i32::MAX).is_err());
    }

    /// What is recorded for a container is its own: the namespace, its
    /// holders, and nothing of another container; forgetting it forgets it
    /// alone.
    #[test]
    fn a_container_has_a_record_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(&dir.path().join("db.sqlite"));
        assert!(!records.exists("a"));
        records.record("a", &mine()).unwrap();
        records.record("b", &mine()).unwrap();
        let me = std::process::id() as i32;
        records.add_holder("a", me, 0, "monitor").unwrap();
        // (no such process: no holder)
        records.add_holder("a", i32::MAX, 0, "monitor").unwrap();
        let a = records.load("a").unwrap();
        assert!(a.namespace(Kind::Net).unwrap().is_same(&mine()));
        assert_eq!(a.holders.len(), 1);
        assert_eq!(a.holders[0].pid, me);
        assert!(records.load("b").unwrap().holders.is_empty());
        // a record replaced has no holder of the one before
        records.record("a", &mine()).unwrap();
        assert!(records.load("a").unwrap().holders.is_empty());
        records.forget("a").unwrap();
        assert!(!records.exists("a"));
        assert!(records.exists("b"));
    }

    /// A record that fails halfway (the write of the namespace, after the
    /// holders were cleared) leaves the old record whole.
    #[test]
    fn a_failed_record_leaves_the_old_record() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let records = Records::new(&db);
        let me = std::process::id() as i32;
        records.record("a", &mine()).unwrap();
        records.add_holder("a", me, 0, "monitor").unwrap();
        let c = velarx_nsid::store::open(&db).unwrap();
        c.execute_batch(
            "CREATE TRIGGER fails BEFORE INSERT ON namespaces BEGIN SELECT RAISE(ABORT, 'no'); END",
        )
        .unwrap();
        assert!(records.record("a", &mine()).is_err());
        let a = records.load("a").unwrap();
        assert!(a.namespace(Kind::Net).unwrap().is_same(&mine()));
        assert_eq!(a.holders.len(), 1);
    }

    /// The records are read through one connection, not one for each call.
    #[test]
    fn the_records_keep_their_connection() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(&dir.path().join("db.sqlite"));
        records
            .with(|c, _| c.execute_batch("CREATE TEMP TABLE kept (x)"))
            .unwrap();
        records
            .with(|c, _| c.execute_batch("INSERT INTO kept VALUES (1)"))
            .unwrap();
    }

    /// One whose holders are gone opens through a process of the container
    /// that lives in it, and only when that is in the recorded one.
    #[test]
    fn a_recorded_namespace_opens_through_a_process_in_it() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(&dir.path().join("db.sqlite"));
        // (the first process of a container, in a namespace of its own: it
        // says so once it is there, or ends, which closes its output)
        let mut init = std::process::Command::new("unshare")
            .args(["-rn", "sh", "-c", "echo in && exec sleep 60"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = String::new();
        let read = std::io::BufRead::read_line(
            &mut std::io::BufReader::new(init.stdout.take().unwrap()),
            &mut said,
        );
        if !matches!(read, Ok(n) if n > 0) {
            // (no user and network namespaces for this user here)
            let ended = init.wait();
            eprintln!("skipped: unshare -rn is not available: {read:?} {ended:?}");
            return;
        }
        let pid = init.id() as i32;
        let recorded = velarx_nsid::open_file(&format!("/proc/{pid}/ns/net"))
            .and_then(|f| velarx_nsid::id_of(f.as_fd()))
            .unwrap();
        assert!(!recorded.is_same(&mine()), "a namespace of its own");
        records.record("c", &recorded).unwrap();
        // (root opens it by its handle)
        if !rustix::process::geteuid().is_root() {
            assert!(records.open("c", &[]).is_none(), "no holder lives");
        }
        let opened = records.open("c", &[pid]).unwrap();
        assert!(opened.id().unwrap().is_same(&recorded));
        // (a process in another namespace is not the container's)
        let me = std::process::id() as i32;
        if !rustix::process::geteuid().is_root() {
            assert!(records.open("c", &[me]).is_none());
        }
        init.kill().unwrap();
        init.wait().unwrap();
    }

    /// The namespace of a container is opened again through the descriptor
    /// its holder keeps, and only when it is the recorded one.
    #[test]
    fn a_recorded_namespace_opens_through_its_holder() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(&dir.path().join("db.sqlite"));
        let me = std::process::id() as i32;
        assert!(records.open("c", &[]).is_none(), "nothing recorded");
        let held = Netns::of_process(me).unwrap();
        records.record("c", &mine()).unwrap();
        records
            .add_holder("c", me, held.fd().as_raw_fd(), "monitor")
            .unwrap();
        assert!(records
            .open("c", &[])
            .unwrap()
            .id()
            .unwrap()
            .is_same(&mine()));
        assert_eq!(
            records.held_path("c", "monitor").unwrap(),
            held.path(),
            "the descriptor of the holder"
        );
        assert!(records.held_path("c", "pasta").is_none());
        // a newer holder whose descriptor opens no namespace is passed over
        let mut idle = std::process::Command::new("sleep")
            .arg("60")
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap();
        records
            .add_holder("c", idle.id() as i32, 0, "monitor")
            .unwrap();
        let found = records.held_path("c", "monitor");
        idle.kill().unwrap();
        idle.wait().unwrap();
        assert_eq!(found.unwrap(), held.path(), "the one that opens it");
        // a descriptor of another namespace is not it
        let mut other = mine();
        other.ino += 1;
        if let Some(h) = other.handle.as_mut() {
            h.bytes[0] ^= 1;
        }
        records.record("d", &other).unwrap();
        records
            .add_holder("d", me, held.fd().as_raw_fd(), "monitor")
            .unwrap();
        assert!(records.open("d", &[]).is_none());
        assert!(
            records.held_path("d", "monitor").is_none(),
            "no path to a namespace that is not the recorded one"
        );
    }
}
