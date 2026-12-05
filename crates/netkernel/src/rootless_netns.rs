// SPDX-License-Identifier: Apache-2.0
//! The network namespace of the rootless bridge networks.
//!
//! Rootless, the links of the bridge networks cannot be made in the network
//! namespace of the host: they live in a namespace of their own, connected
//! to the host by pasta, that every container on a bridge network reaches
//! through its veth.  It must outlive the command that made it, and nothing
//! keeps a namespace but a process in it, a bind mount in a mount namespace
//! that lives, or an open descriptor: the mount namespace of a command ends
//! with the last process in it, and there is none that is kept alive for
//! this.  So a process lives in it: `velarx netns-holder`, which makes the
//! namespace, tells it is ready and sleeps until it is stopped (the rootless
//! network namespace is given up when no bridge in it has a port, see
//! `Rootless::release_if_unused`).  It exists only
//! while bridge networks are in use, never otherwise, in a scope of its own
//! (`velarx-netns-*.scope`) when a systemd manager answers: the unit or
//! terminal of the command that started it may stop before the containers
//! of the others.
//!
//! The namespace is not pinned: who it is (device, inode and file handle,
//! like the `userns` table) and its holder (pid and start time) are in the
//! namespaces tables of the store (`velarx_nsid::store`, scope
//! [`velarx_nsid::store::ROOTLESS_NETNS`]).  Whoever needs the namespace
//! opens `/proc/PID/ns/net` of the holder: every process of the user lives
//! in the one user-namespace tree (`userns::tree`), so it may, and it
//! checks that it is the recorded one.  The pasta of the namespace runs on
//! that path and does not watch it (pasta cannot be asked to open the
//! directory of a process's descriptors): the holder stops it when it ends
//! (asked to, not killed), and whoever finds the holder gone stops it: the
//! next holder before it starts its own, the release of the namespace, the
//! sweep when the engine starts.  The holder that was killed (kill
//! -9, the out-of-memory killer, a stopped scope) while containers have
//! links there is told from a namespace that is gone by looking for a
//! process of the tree that is in the recorded namespace (the DNS server, the
//! port forwarders, the monitor of a container); the next holder is
//! started in that namespace, as podman rejoins a running container's
//! namespaces when its pause process is gone, and the bridges stay one (and
//! the pasta is started again, on the new holder).  When nothing keeps it
//! the kernel has destroyed it, the record is stale, and the next start
//! makes a new one.

use crate::error::NetworkResult;
use crate::pasta::Supervisor;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use tracing::{debug, warn};
use velarx_nsid::{store, tree, Holder, Kind, NamespaceId};

/// The file a setup holds (shared) while it uses the namespace, and a
/// release needs (exclusive).
pub const USERS: &str = "rootless-netns.users";

/// The role the holder is recorded with.
pub const ROLE: &str = "netns";

/// The role a monitor that holds the namespace (a descriptor of it) is
/// recorded with.
pub const MONITOR_ROLE: &str = "monitor";

/// The namespaces tables of the store `db`, and the boot they are read for.
pub fn with_store<T>(
    db: &Path,
    f: impl FnOnce(&rusqlite::Connection, &str) -> rusqlite::Result<T>,
) -> io::Result<T> {
    let boot = velarx_nsid::store::boot_id()?;
    let conn = store::open(db)?;
    f(&conn, &boot).map_err(io::Error::other)
}

/// What the database says: the namespace and its holder.
pub struct Record {
    pub id: NamespaceId,
    pub holder: Option<Holder>,
    /// The monitors that hold it, through a descriptor
    pub monitors: Vec<Holder>,
}

pub fn read_record(db: &Path) -> io::Result<Option<Record>> {
    let stored = with_store(db, |c, boot| store::load(c, boot, store::ROOTLESS_NETNS))?;
    let id = stored.namespace(Kind::Net).cloned();
    Ok(id.map(|id| {
        let (monitors, others): (Vec<Holder>, Vec<Holder>) = stored
            .holders
            .into_iter()
            .partition(|h| h.role == MONITOR_ROLE);
        Record {
            id,
            holder: others.into_iter().find(|h| h.role == ROLE),
            monitors,
        }
    }))
}

pub fn write_record(db: &Path, id: &NamespaceId, holder: &Holder) -> io::Result<()> {
    with_store(db, |c, boot| {
        store::in_transaction(c, |c| {
            // (the monitors that hold the namespace stay: a holder that joins
            // the namespace after a killed one is the same namespace's)
            let stored = store::load(c, boot, store::ROOTLESS_NETNS)?;
            let old: Vec<Holder> = stored
                .holders
                .into_iter()
                .filter(|h| h.role != MONITOR_ROLE)
                .collect();
            store::remove_holders(c, boot, store::ROOTLESS_NETNS, &old)?;
            store::store(c, boot, store::ROOTLESS_NETNS, Kind::Net, id)?;
            store::add_holder(c, boot, store::ROOTLESS_NETNS, holder)
        })
    })
}

/// The monitor `pid` holds the namespace through a descriptor: the
/// namespace is found through it when the holder process is gone.
pub fn add_monitor_holder(db: &Path, pid: i32) -> io::Result<()> {
    let start = velarx_nsid::start_time(pid)
        .ok_or_else(|| io::Error::other("the monitor's start time is not known"))?;
    with_store(db, |c, boot| {
        store::add_holder(
            c,
            boot,
            store::ROOTLESS_NETNS,
            &Holder {
                pid,
                start,
                role: MONITOR_ROLE.into(),
            },
        )
    })
}

/// The monitor `pid` lets go of the namespace (its container's network is
/// released).
pub fn remove_monitor_holder(db: &Path, pid: i32) -> io::Result<()> {
    let Some(start) = velarx_nsid::start_time(pid) else {
        return Ok(());
    };
    with_store(db, |c, boot| {
        store::remove_holders(
            c,
            boot,
            store::ROOTLESS_NETNS,
            &[Holder {
                pid,
                start,
                role: MONITOR_ROLE.into(),
            }],
        )
    })
}

pub fn forget_record(db: &Path) -> io::Result<()> {
    with_store(db, |c, boot| {
        store::drop_scope(c, boot, store::ROOTLESS_NETNS)
    })
}

/// The pid file of the pasta of the namespace of `run`.
pub fn pasta_pid_file(run: &Path) -> PathBuf {
    run.join("rootless-netns.pasta.pid")
}

pub fn ns_path(pid: i32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/ns/net"))
}

/// Lock the use of the namespace of `run` for a setup of a container's
/// networks, until the file is dropped: between the namespace being made
/// and the bridge being in it nothing shows that it is used, and a release
/// (the cleanup of the last container of the others) would take it away.
pub fn keep(run: &Path) -> io::Result<std::fs::File> {
    let f = users_file(run)?;
    velarx_sys::flock::flock_retrying(&f, rustix::fs::FlockOperation::LockShared)?;
    Ok(f)
}

/// The lock a release holds while it looks whether the namespace is used:
/// it waits for the setups under way, then sees their bridges.  A release
/// that gave up instead would leave the namespace and its pasta to a setup
/// that fails, or to a `network create` that only looks at the routes.
/// Never taken while [`keep`] is held by the same task.
pub fn release_lock(run: &Path) -> io::Result<std::fs::File> {
    let f = users_file(run)?;
    velarx_sys::flock::flock_retrying(&f, rustix::fs::FlockOperation::LockExclusive)?;
    Ok(f)
}

pub fn users_file(run: &Path) -> io::Result<std::fs::File> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(run)?;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(run.join(USERS))
}

/// The network namespace at PATH, opened, if it is `recorded`.  The
/// descriptor is what is compared: the process may exit meanwhile, and the
/// namespace stays what it was while the descriptor is open.  A file that
/// is not a namespace (the pin of a crash, no longer a mount) or another
/// one is not it.
pub fn open_if(path: &Path, recorded: &NamespaceId) -> Option<OwnedFd> {
    let fd = OwnedFd::from(std::fs::File::open(path).ok()?);
    velarx_nsid::id_of(fd.as_fd())
        .ok()
        .filter(|id| id.is_same(recorded))
        .map(|_| fd)
}

/// A way to the rootless network namespace.
pub struct Found {
    /// Where it was opened: `/proc/PID/ns/net` of the holder or of a process
    /// in it.
    pub path: PathBuf,
    /// The namespace, open: it stays the recorded one whatever happens to
    /// the path.
    pub ns: OwnedFd,
    /// Whether the holder lives and is in it; else it is gone (or not in
    /// it) and the namespace was found by other means.
    pub holder: bool,
}

/// The namespace `run` records, if something keeps it: the holder, or the
/// first of `members` (a thunk: the database is read only when the holder
/// fails) that is in it.  None when nothing does: the namespace is gone,
/// whatever the records say.  Namespaces tables that cannot be read are an
/// error.
pub fn locate(
    run: &Path,
    db: &Path,
    members: impl FnOnce() -> io::Result<Vec<i32>>,
) -> io::Result<Option<Found>> {
    let Some(rec) = read_record(db)? else {
        return Ok(None);
    };
    let holder = rec
        .holder
        .filter(|h| velarx_nsid::start_time(h.pid) == Some(h.start))
        .and_then(|h| open_if(&ns_path(h.pid), &rec.id).map(|ns| (h.pid, ns)));
    if let Some((pid, ns)) = holder {
        return Ok(Some(Found {
            path: ns_path(pid),
            ns,
            holder: true,
        }));
    }
    // (a monitor that holds it through a descriptor)
    for m in rec
        .monitors
        .iter()
        .filter(|h| velarx_nsid::start_time(h.pid) == Some(h.start))
    {
        let Some(fd) = velarx_nsid::fd_of(m.pid as u32, Kind::Net, &rec.id) else {
            continue;
        };
        let path = PathBuf::from(format!("/proc/{}/fd/{fd}", m.pid));
        if let Some(ns) = open_if(&path, &rec.id) {
            return Ok(Some(Found {
                path,
                ns,
                holder: false,
            }));
        }
    }
    // (the pasta of the namespace is in it, and keeps it for as long as it
    // runs: it is no reason for the namespace to stay; it is told by what it
    // is, a pasta started with that pid file, not by a number in a file: a
    // stale file whose pid another process has is not it)
    let pid_file = pasta_pid_file(run);
    Ok(members()?
        .into_iter()
        .filter(|p| !crate::pasta::is_pasta_of(*p, &pid_file))
        .find_map(|pid| {
            open_if(&ns_path(pid), &rec.id).map(|ns| Found {
                path: ns_path(pid),
                ns,
                holder: false,
            })
        }))
}

/// The rootless network namespace of the networks in `run` (`<run>/networks`
/// of the state directory), if something keeps it: the holder, or when it is
/// gone another process of the tree that is in the same namespace.
pub fn path_in(
    run: &Path,
    db: &Path,
    members: impl FnOnce() -> io::Result<Vec<i32>>,
) -> io::Result<Option<PathBuf>> {
    Ok(locate(run, db, members)?.map(|f| f.path))
}

/// Stop the holder and forget the namespace: it ends with the last process
/// or descriptor in it.
pub fn stop(db: &Path) {
    match read_record(db) {
        Ok(Some(Record {
            holder: Some(h), ..
        })) => {
            // (the pidfd first, then the start time: a pid that was reused has
            // another one, and the pidfd is the process it was opened for)
            let holder = velarx_sys::pidfd::open(h.pid)
                .ok()
                .filter(|_| velarx_nsid::start_time(h.pid) == Some(h.start));
            if let Some(holder) = holder {
                match rustix::process::pidfd_send_signal(&holder, rustix::process::Signal::TERM) {
                    Ok(()) => {
                        // (it stops its pasta before it ends: wait for it
                        // while the caller holds the locks, else a holder
                        // and a pasta started next would be its late work's
                        // to stop; the bound is the poll's timeout)
                        if !crate::pasta::wait_exit(&holder, std::time::Duration::from_secs(10)) {
                            tracing::warn!("the holder of the network namespace does not end");
                        }
                    }
                    Err(rustix::io::Errno::SRCH) => {}
                    Err(e) => tracing::warn!("stop the holder of the network namespace: {e}"),
                }
            }
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("read the record of the rootless network namespace: {e}"),
    }
    if let Err(e) = forget_record(db) {
        tracing::warn!("forget the rootless network namespace: {e}");
    }
}

/// The name the pasta of the namespace is watched by.
pub const PASTA_WATCH: &str = "rootless-netns";

/// The rootless network namespace of a run root, as the bridge driver
/// makes, finds and releases it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Rootless {
    /// `<state>/networks`
    pub run: PathBuf,
    /// The store's database: the record of the namespace
    pub db: PathBuf,
    /// A holder started now goes in a scope of its own, not in the cgroup
    /// of the caller (the engine's choice of the call)
    #[serde(skip)]
    pub own_scope: bool,
    /// The watch of its pasta: the engine's, none in a monitor
    #[serde(skip)]
    pub supervisor: Option<Arc<Supervisor>>,
}

impl Rootless {
    /// The namespace, made and connected to the host by pasta if needed:
    /// the process that holds it and the pasta live until it is released.
    pub fn ensure(&self) -> NetworkResult<PathBuf> {
        // (a release does not take it away while its pasta is started)
        let _keep = keep(&self.run)?;
        let pid_file = pasta_pid_file(&self.run);
        let log_file = self.run.join("rootless-netns.pasta.log");
        std::fs::create_dir_all(&self.run)?;
        let _lock = crate::bridge::lock_networks(&self.run)?;
        let (path, started) = start(&self.run, &self.db, self.own_scope)?;
        if started {
            // (a pasta that runs is on the holder before this one, or on a
            // namespace that is gone: it is waited for, its tap device
            // would make the next pasta fail)
            crate::pasta::stop(&pid_file, true);
        }
        crate::dnsrec::set_upstream(&self.run, crate::pasta::PASTA_DNS)?;
        if crate::pasta::is_running(&pid_file) {
            return Ok(path);
        }
        let prog = crate::pasta::require_pasta()?;
        let as_root = rustix::process::geteuid().is_root();
        let plan = crate::pasta::plan(&prog, &[], None, &[], as_root);
        crate::pasta::start(&plan.argv, &path, &pid_file, &log_file)?;
        tracing::info!("the rootless network namespace is connected by pasta");
        if let Some(s) = &self.supervisor {
            s.watch(PASTA_WATCH, plan.argv, &path, &pid_file, &log_file);
        }
        Ok(path)
    }

    /// The namespace, made if needed, opened: a monitor holds it for as
    /// long as its container lives, so that it outlives a holder that is
    /// killed.
    pub fn open(&self) -> NetworkResult<Option<OwnedFd>> {
        // (a release does not take the namespace away until it is opened)
        let _keep = keep(&self.run)?;
        self.ensure()?;
        Ok(locate(&self.run, &self.db, velarx_nsid::tree::members)?.map(|f| f.ns))
    }

    /// Where the namespace is, if it lives: none is made.
    pub fn path(&self) -> NetworkResult<Option<PathBuf>> {
        Ok(path_in(&self.run, &self.db, velarx_nsid::tree::members)?)
    }

    /// A monitor that held the namespace lets go of it: this process, when
    /// it is one (no record for any other).
    pub fn leave(&self) {
        if let Err(e) = remove_monitor_holder(&self.db, std::process::id() as i32) {
            tracing::debug!("the monitor is still a holder of the namespace: {e}");
        }
    }
}

/// Start the holder, if it does not live: the path of the namespace
/// (`/proc/PID/ns/net` of the holder) and whether the holder was started
/// now (a new namespace, or one that was found by other means: a pasta on
/// the path of the holder before is on a process that is gone, and must be
/// stopped before another one starts, which it would keep from making its
/// tap device).  When the holder is gone but a process of the tree keeps
/// its namespace, the new holder joins that namespace: the containers that
/// have links there stay on the same bridges.  The caller holds the lock of
/// the networks.
pub fn start(run: &Path, db: &Path, own_scope: bool) -> io::Result<(PathBuf, bool)> {
    let join = match locate(run, db, tree::members)? {
        Some(f) if f.holder => return Ok((f.path, false)),
        found => found,
    };
    if join.is_none() {
        // nothing keeps the recorded namespace: what is left of it goes
        forget_record(db)?;
    }
    // The namespace to join goes to the holder as descriptor 4: the process
    // it was found through may exit meanwhile, the descriptor keeps it.
    // (Both descriptors are moved above 10 first, so that the dup2 to 3 and
    // 4 in the child never overwrites one of them.)
    let high = |fd: std::os::fd::BorrowedFd<'_>| -> io::Result<OwnedFd> {
        Ok(rustix::io::fcntl_dupfd_cloexec(fd, 10)?)
    };
    let join_fd = join.as_ref().map(|f| high(f.ns.as_fd())).transpose()?;
    let (ready_r, ready_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let ready_w = high(ready_w.as_fd())?;
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    // (the directory and the path only say, in `ps`, whose holder it is and
    // where the namespace was found)
    cmd.arg("netns-holder")
        .arg(run)
        .args(join.as_ref().map(|f| &f.path))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let fd = ready_w.as_raw_fd();
    let ns_fd = join_fd.as_ref().map(|f| f.as_raw_fd());
    // (both sources are above 10: dup2 never overwrites one, and clears
    // close-on-exec)
    velarx_sys::spawn::pre_exec(&mut cmd, move |child| {
        let _ = rustix::process::setsid();
        child.dup2(fd, 3)?;
        if let Some(ns) = ns_fd {
            child.dup2(ns, 4)?;
        }
        Ok(())
    });
    let mut child = cmd.spawn().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("start the holder of the network namespace: {e}"),
        )
    })?;
    drop(ready_w);
    drop(join_fd);
    let pid = child.id() as i32;
    // (the child is not reaped yet: the pidfd is its own)
    let pidfd = match velarx_sys::pidfd::open_child(pid) {
        Ok(pidfd) => pidfd,
        Err(e) => {
            // (nothing else would stop and reap it)
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    let mut byte = [0u8; 1];
    let ready = std::fs::File::from(ready_r).read(&mut byte);
    if !matches!(ready, Ok(1)) {
        // (not reaped yet: the pid is still the child's)
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "the holder of the rootless network namespace could not make it",
        ));
    }
    // (it is not for this process to wait for: it ends when stopped; a
    // failure from here on stops it, and this thread reaps it)
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    let recorded = record_holder(db, own_scope, pid);
    if recorded.is_err() {
        let _ = rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::TERM);
    }
    recorded
}

/// What `start` does once the holder `pid` made the namespace: its scope
/// and the record.
fn record_holder(db: &Path, own_scope: bool, pid: i32) -> io::Result<(PathBuf, bool)> {
    // It serves the containers of every command and unit: in a scope of its
    // own when a manager answers, so that it does not end with the cgroup of
    // the command or unit that happened to start it.  Started for a
    // container with `--cgroups=disabled` (`own_scope` false), it stays in
    // the caller's cgroup and nothing asks the manager: it ends with the
    // caller's session or unit, and the networks of the containers in it
    // with it.
    if own_scope && velarx_wire::sdbus::scope_manager_answers().map_err(io::Error::other)? {
        let unit = format!(
            "velarx-netns-{pid}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        if let Err(e) = velarx_wire::sdbus::start_scope(
            velarx_wire::sdbus::system_manager().map_err(io::Error::other)?,
            &unit,
            "velarx rootless network namespace",
            &[pid as u32],
            false,
            None,
            true,
        ) {
            return Err(io::Error::new(
                e.kind(),
                format!("put the holder of the network namespace in a scope: {e}"),
            ));
        }
    }
    let gone = || io::Error::other("the holder of the network namespace is gone");
    let start = velarx_nsid::start_time(pid).ok_or_else(gone)?;
    let ns = std::fs::File::open(ns_path(pid)).map_err(|_| gone())?;
    let id = velarx_nsid::id_of(ns.as_fd()).map_err(|_| gone())?;
    write_record(
        db,
        &id,
        &Holder {
            pid,
            start,
            role: crate::rootless_netns::ROLE.into(),
        },
    )?;
    tree::register_holder(pid as u32, "netns");
    Ok((ns_path(pid), true))
}

/// The holder: a process in a new network namespace, loopback up, or, when
/// `join`, in the namespace of descriptor 4, which the starter
/// checked to be the one the namespaces tables record (the holder
/// before this one died: its loopback is up already).  Descriptor 3 is
/// where it says it is ready.
pub fn holder_main(run: &Path, join: bool, startup: &velarx_sys::fd::Startup) -> ! {
    let made = if join {
        // (descriptor 4 is the namespace the starter passed; setns and
        // close are the whole use of it)
        startup.adopt(4).is_some_and(|ns| {
            rustix::thread::move_into_link_name_space(
                ns.as_fd(),
                Some(rustix::thread::LinkNameSpaceType::Network),
            )
            .is_ok()
        })
    } else {
        velarx_sys::ns::unshare(rustix::thread::UnshareFlags::NEWNET).is_ok()
            && crate::netlink::Netlink::open()
                .and_then(|mut nl| {
                    let lo = nl.link_index("lo")?;
                    if lo > 0 {
                        nl.link_up(lo)?;
                    }
                    Ok(())
                })
                .is_ok()
    };
    // (it lives as long as bridges are used: not in the directory of the
    // command that started it, which a host would have to unmount)
    let _ = std::env::set_current_dir("/");
    // (descriptor 3 is the pipe the starter passed; the write and the close
    // are the whole use of it)
    if let Some(ready) = startup.adopt(3) {
        if made {
            let _ = rustix::io::write(&ready, &[1u8]);
        }
    }
    if !made {
        std::process::exit(1);
    }
    // It lives until it is asked to end (the release of the namespace, a
    // stopped scope, the end of the session): then the pasta of the
    // namespace, which does not watch the holder, goes with it.  A holder
    // that is killed cannot: the pasta goes with the next holder or the
    // release of the namespace.
    let signals = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];
    if let Ok(guard) = velarx_sys::signal::SignalGuard::new(&signals) {
        if let Some(fd) = guard.fd() {
            use rustix::event::{poll, PollFd, PollFlags};
            loop {
                let mut fds = [PollFd::new(&fd, PollFlags::IN)];
                match poll(&mut fds, None) {
                    Err(rustix::io::Errno::INTR) => continue,
                    _ if guard.read().is_empty() => continue,
                    _ => break,
                }
            }
            // (only the pasta of this namespace: a holder that is late must
            // not stop the pasta of the holder that came after it)
            let me = PathBuf::from(format!("/proc/{}/ns/net", std::process::id()));
            crate::pasta::stop_on(&pasta_pid_file(run), &me, true);
            std::process::exit(0);
        }
    }
    velarx_sys::process::pause_forever()
}

/// The processes of the rootless namespace as they are found beforehand: a
/// thread that Landlock confines cannot read the `/proc` entries of the
/// processes outside its domain (`ptrace` access), so what names them (the
/// command line of its pasta, the namespace of its holder) is found by the
/// caller before it confines ([`Rootless::hold`]) and used after.
pub struct Held {
    pasta: crate::pasta::Found,
    /// The namespace, open: none when nothing keeps it
    pub(crate) ns: Option<Found>,
    /// The namespace the database recorded when nothing kept it: the
    /// release goes on only while the record is the same
    record: Option<velarx_nsid::NamespaceId>,
}

impl Held {
    /// The path of the namespace held open, which any thread can open:
    /// none when nothing keeps it.
    pub fn path(&self) -> Option<PathBuf> {
        self.ns
            .as_ref()
            .map(|f| PathBuf::from(velarx_sys::fd::proc_raw(f.ns.as_raw_fd())))
    }
}

impl Rootless {
    /// Find the pasta and the namespace of the rootless bridges.
    pub fn hold(&self) -> NetworkResult<Held> {
        let pid_file = pasta_pid_file(&self.run);
        let pasta = crate::pasta::find(&pid_file, true);
        let ns = locate(&self.run, &self.db, velarx_nsid::tree::members)?;
        let record = match &ns {
            Some(_) => None,
            None => read_record(&self.db)?.map(|r| r.id),
        };
        Ok(Held { pasta, ns, record })
    }

    /// Whether what [`Self::hold`] found is still what the database records,
    /// under the locks of [`Self::release_unused`]: another release may have
    /// given the namespace up since, and a setup made a new one, which is not
    /// this release's to stop.
    fn still_recorded(&self, held: &Held) -> NetworkResult<bool> {
        let now = read_record(&self.db)?.map(|r| r.id);
        Ok(match (&held.ns, now) {
            (Some(found), Some(now)) => {
                velarx_nsid::id_of(found.ns.as_fd()).is_ok_and(|id| id.is_same(&now))
            }
            (Some(_), None) => false,
            (None, now) => match (now, &held.record) {
                (None, None) => true,
                (Some(now), Some(then)) => now.is_same(then),
                _ => false,
            },
        })
    }

    /// Give the rootless network namespace and its pasta up when no bridge
    /// in it has a port (podman keeps its rootless-netns while it is used):
    /// its bridges and its table go with it.  What a holder or a pasta left
    /// behind a namespace that is gone is removed too.  It runs when a bridge
    /// network is released or removed; `system prune` and `system check
    /// --repair` run it for the holder whose last container's release never
    /// ran.  The watch of its pasta ends first: it would start the pasta
    /// stopped here again.
    pub fn release_if_unused(&self) {
        self.release_rootless(None);
    }

    /// [`Self::release_if_unused`] with what [`Self::hold`] found before the
    /// caller confined itself (it is checked against the record under the
    /// locks).
    pub fn release_held(&self, held: Held) {
        self.release_rootless(Some(held));
    }

    fn release_rootless(&self, held: Option<Held>) {
        match self.release_unused(held) {
            Ok(true) => debug!("the rootless network namespace is unused: released"),
            Ok(false) => {}
            Err(e) => warn!("release the rootless network namespace: {e}"),
        }
    }

    fn release_unused(&self, held: Option<Held>) -> NetworkResult<bool> {
        let run = &self.run;
        let pid_file = pasta_pid_file(run);
        // (after the setups under way: their bridges keep the namespace)
        let _users = release_lock(run)?;
        let _lock = crate::bridge::lock_networks(run)?;
        // (found under the locks; else what was found before is checked to be
        // what is recorded now)
        let held = match held {
            None => self.hold()?,
            Some(held) if self.still_recorded(&held)? => held,
            Some(_) => return Ok(false),
        };
        let Held { pasta, ns, .. } = held;
        let stop_pasta = || {
            if let Some(s) = &self.supervisor {
                s.unwatch(PASTA_WATCH);
            }
            crate::pasta::stop_found(&pid_file, pasta, true)
        };
        let Some(found) = ns else {
            // no process is in the namespace any more: what is left of it
            // goes
            stop_pasta();
            stop(&self.db);
            return Ok(false);
        };
        // (a bridge stays after its last container, until its network goes:
        // here the namespace takes it, and the table, with it)
        let used = crate::bridge::in_netns(found.ns.as_fd(), || {
            let links = crate::netlink::Netlink::open()?.links()?;
            Ok(links.iter().any(|b| {
                b.kind == "bridge"
                    && b.alias.starts_with(crate::bridge::OWNER_PREFIX)
                    && links.iter().any(|l| l.master == b.index)
            }))
        })?;
        if used {
            return Ok(false);
        }
        stop_pasta();
        stop(&self.db);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use velarx_nsid::{Kind, NamespaceId};

    /// The store of the directory of the test.
    fn db(run: &Path) -> PathBuf {
        run.parent().unwrap().join("db.sqlite")
    }

    fn located(run: &Path, members: impl FnOnce() -> Vec<i32>) -> Option<Found> {
        locate(run, &db(run), || Ok(members())).unwrap()
    }

    #[test]
    fn a_release_waits_for_the_setups_under_way() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("networks");
        drop(release_lock(&run).unwrap());
        let setup = keep(&run).unwrap();
        // (a second setup of the same process is not held back by it)
        let other = keep(&run).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let r = run.clone();
        let release = std::thread::spawn(move || {
            let lock = release_lock(&r).unwrap();
            tx.send(()).unwrap();
            lock
        });
        drop(other);
        // (an upper bound for a lock that must not come)
        let early = rx.recv_timeout(std::time::Duration::from_millis(200));
        assert!(early.is_err(), "the release overtook a setup");
        drop(setup);
        rx.recv().unwrap();
        let held = release.join().unwrap();
        // and a setup waits for the release
        let f = users_file(&run).unwrap();
        assert!(rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockShared).is_err());
        // (let go of before it is closed: a program another test starts
        // holds a copy of the descriptor, and the lock, until it is executed)
        rustix::fs::flock(&held, rustix::fs::FlockOperation::Unlock).unwrap();
        drop(held);
        assert!(rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockShared).is_ok());
    }

    fn mine() -> NamespaceId {
        let f = std::fs::File::open("/proc/self/ns/net").unwrap();
        velarx_nsid::id_of(f.as_fd()).unwrap()
    }

    fn write(run: &Path, pid: i32, start: u64, id: &NamespaceId) {
        write_record(
            &db(run),
            id,
            &Holder {
                pid,
                start,
                role: crate::rootless_netns::ROLE.into(),
            },
        )
        .unwrap();
    }

    /// A record that fails halfway (the write of the namespace, after the
    /// old holder was removed) leaves the old record whole.
    #[test]
    fn a_failed_write_record_leaves_the_old_record() {
        let dir = tempfile::tempdir().unwrap();
        let run = &networks(&dir);
        let id = mine();
        write(run, 42, 7, &id);
        with_store(&db(run), |c, _| {
            c.execute_batch(
                "CREATE TRIGGER fails BEFORE INSERT ON namespaces BEGIN SELECT RAISE(ABORT, 'no'); END",
            )
        })
        .unwrap();
        let holder = Holder {
            pid: 43,
            start: 8,
            role: ROLE.into(),
        };
        assert!(write_record(&db(run), &id, &holder).is_err());
        let rec = read_record(&db(run)).unwrap().unwrap();
        assert!(rec.id.is_same(&id));
        assert_eq!(rec.holder.unwrap().pid, 42);
    }

    #[test]
    fn the_record_keeps_the_identity_of_the_namespace_and_its_holder() {
        let dir = tempfile::tempdir().unwrap();
        let run = &networks(&dir);
        assert!(read_record(&db(run)).unwrap().is_none());
        let id = mine();
        write(run, 42, 7, &id);
        let rec = read_record(&db(run)).unwrap().unwrap();
        assert!(rec.id.is_same(&id));
        let h = rec.holder.unwrap();
        assert_eq!((h.pid, h.start, h.role.as_str()), (42, 7, ROLE));
        // the next holder replaces the last
        write(run, 43, 8, &id);
        assert_eq!(
            read_record(&db(run)).unwrap().unwrap().holder.unwrap().pid,
            43
        );
        // the scope is its own: the tree's records are not touched
        with_store(&db(run), |c, boot| {
            store::store(c, boot, store::TREE, Kind::User, &mine())
        })
        .unwrap();
        forget_record(&db(run)).unwrap();
        assert!(read_record(&db(run)).unwrap().is_none());
        let tree_user = with_store(&db(run), |c, boot| store::load(c, boot, store::TREE)).unwrap();
        assert!(tree_user.namespace(Kind::User).is_some());
    }

    #[test]
    fn the_namespace_is_the_holder_s_while_it_lives() {
        let dir = tempfile::tempdir().unwrap();
        let run = &networks(&dir);
        let me = std::process::id() as i32;
        let start = velarx_nsid::start_time(me).unwrap();
        assert!(located(run, Vec::new).is_none(), "no holder yet");
        write(run, me, start, &mine());
        let found = located(run, Vec::new).unwrap();
        assert!(found.holder);
        assert_eq!(found.path, PathBuf::from(format!("/proc/{me}/ns/net")));
        // the pid of another process now
        write(run, me, start + 1, &mine());
        assert!(located(run, Vec::new).is_none());
        write(run, i32::MAX, 1, &mine());
        assert!(located(run, Vec::new).is_none());
        forget_record(&db(run)).unwrap();
        assert!(located(run, || vec![me]).is_none());
    }

    /// The pasta of the namespace is no member that keeps it, told by what
    /// it is: a pid file that names a process that is not a pasta (a pid
    /// reused) does not hide that process.
    #[test]
    fn a_stale_pid_file_does_not_hide_a_member() {
        let dir = tempfile::tempdir().unwrap();
        let run = &networks(&dir);
        let me = std::process::id() as i32;
        write(run, i32::MAX, 1, &mine());
        std::fs::write(pasta_pid_file(run), me.to_string()).unwrap();
        let found = located(run, || vec![me]).unwrap();
        assert!(!found.holder);
        assert_eq!(found.path, PathBuf::from(format!("/proc/{me}/ns/net")));
    }

    /// The members are read when nothing else keeps the namespace: a
    /// database that cannot be read is the error of the lookup, not "gone".
    #[test]
    fn a_database_that_cannot_be_read_is_an_error_of_the_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let run = &networks(&dir);
        write(run, i32::MAX, 1, &mine());
        let e = locate(run, &db(run), || Err(io::Error::other("unreadable")))
            .err()
            .unwrap();
        assert!(e.to_string().contains("unreadable"), "{e}");
    }

    #[test]
    fn a_namespace_whose_holder_died_is_found_through_a_process_in_it() {
        let dir = tempfile::tempdir().unwrap();
        let run = &networks(&dir);
        let me = std::process::id() as i32;
        // the holder is gone; this process is in the namespace it made
        write(run, i32::MAX, 1, &mine());
        let found = located(run, || vec![i32::MAX - 1, me]).unwrap();
        assert!(!found.holder);
        assert_eq!(found.path, ns_path(me));
        // the thunk is not asked while the holder lives
        let start = velarx_nsid::start_time(me).unwrap();
        write(run, me, start, &mine());
        assert!(located(run, || unreachable!()).unwrap().holder);
        // no process in it: the namespace is gone
        write(run, i32::MAX, 1, &mine());
        assert!(located(run, || vec![i32::MAX - 1]).is_none());
        // a process in another namespace is not in it
        let mut other = mine();
        other.ino += 1;
        write(run, i32::MAX, 1, &other);
        assert!(located(run, || vec![me]).is_none(), "another namespace");
        let mut other = mine();
        if let Some(h) = other.handle.as_mut() {
            h.bytes[0] ^= 1;
            write(run, i32::MAX, 1, &other);
            assert!(located(run, || vec![me]).is_none(), "another handle");
        }
    }

    /// A monitor that holds the namespace through a descriptor keeps it when
    /// the holder is killed, and a holder started in it afterwards does not
    /// make it forget the monitor.
    #[test]
    fn a_namespace_whose_holder_was_killed_is_found_through_a_monitor_s_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let run = &networks(&dir);
        let me = std::process::id() as i32;
        let _held = std::fs::File::open("/proc/self/ns/net").unwrap();
        write(run, i32::MAX, 1, &mine());
        add_monitor_holder(&db(run), me).unwrap();
        // (no member of the tree: only the monitor's descriptor says)
        let found = located(run, Vec::new).unwrap();
        assert!(!found.holder);
        assert!(
            found.path.starts_with(format!("/proc/{me}/fd/")),
            "{:?}",
            found.path
        );
        // a new holder in the namespace: the monitor stays one of its users
        write(run, i32::MAX - 1, 1, &mine());
        let rec = read_record(&db(run)).unwrap().unwrap();
        assert_eq!(rec.monitors.len(), 1);
        assert_eq!(rec.holder.map(|h| h.pid), Some(i32::MAX - 1));
        // and lets go of it
        remove_monitor_holder(&db(run), me).unwrap();
        assert!(read_record(&db(run)).unwrap().unwrap().monitors.is_empty());
        assert!(located(run, Vec::new).is_none());
    }

    /// The networks directory of a state directory DIR.
    fn networks(dir: &tempfile::TempDir) -> PathBuf {
        let run = dir.path().join("networks");
        std::fs::create_dir_all(&run).unwrap();
        run
    }
}
