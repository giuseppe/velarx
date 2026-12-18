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

/// The scope that says the last release of the network of container `id`
/// failed ([`Records::release_failed`]).
fn release_failed_scope(id: &str) -> String {
    format!("release-failed/{id}")
}

/// The calls of the records, for the tests of the crates that use them
/// (`test-support`): which thread makes each.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::thread::ThreadId;

    static WATCHED: Mutex<Vec<(PathBuf, Vec<ThreadId>)>> = Mutex::new(Vec::new());

    /// From now on, the threads that call the records of the database `db`.
    pub fn watch(db: &Path) {
        let mut all = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
        all.push((db.to_path_buf(), Vec::new()));
    }

    /// The threads that called the records of `db` since [`watch`].
    pub fn threads(db: &Path) -> Vec<ThreadId> {
        let all = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
        (all.iter().find(|(d, _)| d == db))
            .map(|(_, t)| t.clone())
            .unwrap_or_default()
    }

    pub(super) fn called(db: &Path) {
        let mut all = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, t)) = all.iter_mut().find(|(d, _)| d == db) {
            t.push(std::thread::current().id());
        }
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
        #[cfg(any(test, feature = "test-support"))]
        testing::called(&self.db);
        f(conn, boot).map_err(io::Error::other)
    }

    /// The namespace of container `id` is `ns`; the holders it had are
    /// not its holders.
    pub fn record(&self, id: &str, ns: &NamespaceId) -> io::Result<()> {
        let scope = store::container_scope(id);
        self.with(|c, boot| {
            store::in_transaction(c, |c| {
                store::clear_holders(c, boot, &scope)?;
                store::drop_scope(c, boot, &release_failed_scope(id))?;
                store::store(c, boot, &scope, Kind::Net, ns)
            })
        })
    }

    /// The release of the network of container `id` failed: its namespace
    /// stays recorded for the next release to try again in, and is not one
    /// a setup is making ([`Self::release_failed_at`]).
    pub fn release_failed(&self, id: &str) -> io::Result<()> {
        let scope = store::container_scope(id);
        self.with(|c, boot| {
            store::in_transaction(c, |c| {
                let stored = store::load(c, boot, &scope)?;
                match stored.namespace(Kind::Net) {
                    Some(ns) => store::store(c, boot, &release_failed_scope(id), Kind::Net, ns),
                    None => Ok(()),
                }
            })
        })
    }

    /// Whether the last release of the network of container `id` failed,
    /// and no setup recorded its namespace since.
    pub fn release_failed_at(&self, id: &str) -> bool {
        let scope = release_failed_scope(id);
        self.with(|c, boot| store::load(c, boot, &scope))
            .is_ok_and(|s| s.namespace(Kind::Net).is_some())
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
        self.with(|c, boot| {
            store::in_transaction(c, |c| {
                store::drop_scope(c, boot, &release_failed_scope(id))?;
                store::drop_scope(c, boot, &scope)
            })
        })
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

    /// The namespaces of the pod `pod` are `made`; the holders it had are
    /// not its holders.
    pub fn record_pod(&self, pod: &str, made: &[(Kind, NamespaceId)]) -> io::Result<()> {
        let scope = store::container_scope(pod);
        self.with(|c, boot| {
            store::in_transaction(c, |c| {
                store::drop_scope(c, boot, &scope)?;
                made.iter()
                    .try_for_each(|(kind, id)| store::store(c, boot, &scope, *kind, id))
            })
        })
    }

    /// Process `pid` keeps the namespaces of the pod `pod` as the
    /// descriptors of `fds`.
    pub fn add_pod_holder(
        &self,
        pod: &str,
        pid: i32,
        fds: &[(Kind, i32)],
        role: &str,
    ) -> io::Result<()> {
        let scope = store::container_scope(pod);
        let Some(start) = velarx_nsid::start_time(pid) else {
            return Ok(());
        };
        let holder = Holder {
            pid,
            start,
            role: role.to_string(),
        };
        self.with(|c, boot| {
            store::in_transaction(c, |c| {
                fds.iter().try_for_each(|(kind, fd)| {
                    store::add_held(c, boot, &scope, &holder, *kind, *fd)
                })
            })
        })
    }

    /// Keep `net`, the network namespace made for the pod `pod`, which
    /// nothing else may hold yet: a copy of its descriptor, recorded as one
    /// this process holds as `role`, so that what is released in it later
    /// (by any process) opens it.  It is kept for as long as the copy is.
    pub fn keep_pod_net(&self, pod: &str, net: &Netns, role: &str) -> io::Result<OwnedFd> {
        let kept = net.fd().try_clone_to_owned()?;
        let me = std::process::id() as i32;
        self.add_pod_holder(pod, me, &[(Kind::Net, kept.as_raw_fd())], role)?;
        Ok(kept)
    }

    /// Whether processes other than this one keep every namespace of the
    /// pod `pod` (one that keeps its IPC namespace alone does not keep its
    /// network).
    pub fn pod_held_elsewhere(&self, pod: &str) -> io::Result<bool> {
        let me = std::process::id() as i32;
        let held = self.pod_holders(pod)?;
        Ok(!held.is_empty() && held.iter().all(|pids| pids.iter().any(|pid| *pid != me)))
    }

    /// Whether process `pid` keeps namespaces recorded for the pod `pod`:
    /// not those of a sandbox of the pod that was stopped since.
    pub fn pod_held_by(&self, pod: &str, pid: i32) -> io::Result<bool> {
        let scope = store::container_scope(pod);
        self.with(|c, boot| {
            // (the descriptors of `pid` alone are opened, the first that is
            // the namespace recorded is the answer)
            for (kind, recorded) in store::load(c, boot, &scope)?.namespaces {
                for (holder, fd) in store::held(c, boot, &scope, kind)? {
                    if holder == pid && Self::holds(holder, fd, &recorded) {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        })
    }

    /// Whether the descriptor `fd` of the process `pid` is the namespace
    /// `recorded` (one that closed it and lives on holds nothing).
    fn holds(pid: i32, fd: i32, recorded: &velarx_nsid::NamespaceId) -> bool {
        let opened = velarx_nsid::open_held(&velarx_nsid::path_in(pid as u32, fd));
        opened.is_ok_and(|f| velarx_nsid::id_of(f.as_fd()).is_ok_and(|got| got.is_same(recorded)))
    }

    /// The processes that keep each namespace recorded for the pod `pod`.
    fn pod_holders(&self, pod: &str) -> io::Result<Vec<Vec<i32>>> {
        let scope = store::container_scope(pod);
        self.with(|c, boot| {
            let mut out = Vec::new();
            // (one that closed its descriptors and lives on holds nothing:
            // each is opened and is the namespace recorded)
            for (kind, recorded) in store::load(c, boot, &scope)?.namespaces {
                let mut pids = Vec::new();
                for (pid, fd) in store::held(c, boot, &scope, kind)? {
                    if Self::holds(pid, fd, &recorded) {
                        pids.push(pid);
                    }
                }
                out.push(pids);
            }
            Ok(out)
        })
    }

    /// A number that moves when a namespace is recorded or forgotten.
    pub fn changes(&self) -> io::Result<i64> {
        self.with(|c, _| c.query_row("SELECT n FROM namespace_changes", [], |r| r.get(0)))
    }

    /// Whether namespaces are recorded for the pod `pod`.
    pub fn pod_recorded(&self, pod: &str) -> bool {
        let scope = store::container_scope(pod);
        self.with(|c, boot| Ok(!store::load(c, boot, &scope)?.namespaces.is_empty()))
            .unwrap_or(false)
    }

    /// Whether the namespaces recorded for the pod `pod` are those of `ids`:
    /// another process may have stopped or started it since they were opened.
    pub fn pod_is(&self, pod: &str, ids: &[(Kind, NamespaceId)]) -> io::Result<bool> {
        Ok(self.pods_are(&[(pod, ids.to_vec())])?[0])
    }

    /// [`Records::pod_is`] for each of `pods`, in one look at the records.
    pub fn pods_are(&self, pods: &[(&str, Vec<(Kind, NamespaceId)>)]) -> io::Result<Vec<bool>> {
        self.with(|c, boot| {
            pods.iter()
                .map(|(pod, ids)| {
                    let scope = store::container_scope(pod);
                    let recorded = store::load(c, boot, &scope)?.namespaces;
                    Ok(recorded.len() == ids.len()
                        && ids
                            .iter()
                            .all(|(kind, id)| recorded.iter().any(|(k, r)| k == kind && r == id)))
                })
                .collect()
        })
    }

    /// The namespaces of the pod `pod`, opened again as [`Records::open`]
    /// does: through a holder, by its handle, else through one of `pids`
    /// that is in it (a member whose monitor died, on a kernel without
    /// handles).  `None` unless all of them can be.
    pub fn open_pod(&self, pod: &str, pids: &[i32]) -> Option<Vec<(Kind, OwnedFd)>> {
        let scope = store::container_scope(pod);
        self.with(|c, boot| {
            let mut out = Vec::new();
            for (kind, id) in store::load(c, boot, &scope)?.namespaces {
                // (the one recorded when the first was read: a stop and a
                // start by another process in between give another; a
                // member that moved to another namespace is not it)
                let is_it =
                    |fd: &OwnedFd| velarx_nsid::id_of(fd.as_fd()).is_ok_and(|o| o.is_same(&id));
                let fd = store::reopen(c, boot, &scope, kind)?
                    .filter(is_it)
                    .or_else(|| {
                        pids.iter().find_map(|pid| {
                            velarx_nsid::open_of(&pid.to_string(), kind)
                                .ok()
                                .filter(is_it)
                        })
                    });
                match fd {
                    Some(fd) => out.push((kind, fd)),
                    None => return Ok(None),
                }
            }
            Ok((!out.is_empty()).then_some(out))
        })
        .ok()
        .flatten()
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

    #[test]
    fn the_changes_move_with_the_namespaces_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(&dir.path().join("db.sqlite"));
        let at = |r: &Records| r.changes().unwrap();
        let first = at(&records);
        records.record_pod("p", &[(Kind::Net, mine())]).unwrap();
        let recorded = at(&records);
        assert!(recorded > first);
        // (a holder is no change of what is recorded)
        records
            .add_pod_holder("p", std::process::id() as i32, &[(Kind::Net, 0)], "engine")
            .unwrap();
        assert_eq!(at(&records), recorded);
        records.forget("p").unwrap();
        assert!(at(&records) > recorded);
    }

    /// A process that keeps one namespace of a pod does not keep the pod.
    #[test]
    fn a_pod_is_held_elsewhere_when_all_of_its_namespaces_are() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(&dir.path().join("db.sqlite"));
        let uts = velarx_nsid::own(Kind::Uts).unwrap();
        records
            .record_pod("p", &[(Kind::Net, mine()), (Kind::Uts, uts)])
            .unwrap();
        let ns = |kind: &str| std::fs::File::open(format!("/proc/self/ns/{kind}")).unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .stdin(std::process::Stdio::from(ns("uts")))
            .stdout(std::process::Stdio::from(ns("net")))
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        records
            .add_pod_holder("p", pid, &[(Kind::Uts, 0)], "monitor")
            .unwrap();
        assert!(!records.pod_held_elsewhere("p").unwrap());
        assert!(records.pod_held_by("p", pid).unwrap());
        records
            .add_pod_holder("p", pid, &[(Kind::Uts, 0), (Kind::Net, 1)], "monitor")
            .unwrap();
        assert!(records.pod_held_elsewhere("p").unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// With no holder (and no handle, for one that may not open them), the
    /// namespaces of a pod open through a process that is in them, and only
    /// those recorded: a process in another is not taken.
    #[test]
    fn a_pod_opens_through_a_process_in_its_namespaces() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(&dir.path().join("db.sqlite"));
        let me = std::process::id() as i32;
        let uts = velarx_nsid::own(Kind::Uts).unwrap();
        records
            .record_pod("p", &[(Kind::Net, mine()), (Kind::Uts, uts)])
            .unwrap();
        let open = records
            .open_pod("p", &[me])
            .expect("opened through this process");
        assert_eq!(open.len(), 2);
        // (recorded as a namespace that is gone: the process is in another)
        let gone = velarx_nsid::NamespaceId {
            ino: u64::MAX,
            handle: None,
            ..mine()
        };
        records.record_pod("q", &[(Kind::Net, gone)]).unwrap();
        assert!(records.open_pod("q", &[me]).is_none());
    }

    /// The network namespace kept for a pod is held through the copy of
    /// its descriptor (here: that of this process), whatever became of the
    /// one it was copied from, and no longer once the copy is closed.
    #[test]
    fn a_kept_network_namespace_of_a_pod_is_held_by_its_copy() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(&dir.path().join("db.sqlite"));
        let me = std::process::id() as i32;
        records.record_pod("p", &[(Kind::Net, mine())]).unwrap();
        assert!(!records.pod_held_by("p", me).unwrap());
        let ns = Netns::from(velarx_nsid::open_file("/proc/self/ns/net").unwrap());
        let kept = records.keep_pod_net("p", &ns, "engine").unwrap();
        drop(ns);
        assert!(records.pod_held_by("p", me).unwrap(), "held by the copy");
        drop(kept);
        assert!(!records.pod_held_by("p", me).unwrap(), "the copy is closed");
    }

    #[test]
    fn a_pod_is_what_was_recorded_for_it_last() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(&dir.path().join("db.sqlite"));
        let made = [(Kind::Net, mine())];
        let other = [(Kind::Net, velarx_nsid::own(Kind::Uts).unwrap())];

        records.record_pod("p", &made).unwrap();
        assert!(records.pod_is("p", &made).unwrap());
        let fds = [(Kind::Net, 0)];
        records
            .add_pod_holder("p", std::process::id() as i32, &fds, "engine")
            .unwrap();
        assert!(!records.pod_held_elsewhere("p").unwrap());
        // (a process that lives and keeps nothing of it holds nothing)
        records.add_pod_holder("p", 1, &fds, "monitor").unwrap();
        assert!(!records.pod_held_elsewhere("p").unwrap());
        // (one that keeps the namespace open holds it)
        let ns = std::fs::File::open("/proc/self/ns/net").unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .stdin(std::process::Stdio::from(ns))
            .spawn()
            .unwrap();
        records
            .add_pod_holder("p", child.id() as i32, &fds, "monitor")
            .unwrap();
        assert!(records.pod_held_elsewhere("p").unwrap());
        let pid = child.id() as i32;
        assert!(records.pod_held_by("p", pid).unwrap());
        assert!(!records.pod_held_by("p", 1).unwrap());
        // (a holder of the namespaces of a sandbox made again since keeps
        // none of the new one)
        records.record_pod("p", &other).unwrap();
        records.add_pod_holder("p", pid, &fds, "monitor").unwrap();
        assert!(!records.pod_held_by("p", pid).unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!records.pod_is("p", &made).unwrap());
        records.forget("p").unwrap();
        assert!(!records.pod_is("p", &other).unwrap());
    }
}
