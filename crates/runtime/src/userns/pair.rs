// SPDX-License-Identifier: Apache-2.0
//! The user and mount namespaces of the rootless user.
//!
//! An unprivileged process cannot mount file systems, so every rootless
//! process of a store runs in a user namespace where it is root and in a
//! mount namespace of that user namespace.  There is ONE such pair per run
//! directory (per store and boot), and every process joins it: a container
//! can only join the namespaces of another one (`--network container:`,
//! `--pid container:`, a pod, `cp`) from the user namespace that owns them.
//!
//! A pause process keeps the pair alive: it is started in the pair when the
//! pair is made, does nothing but wait for `SIGTERM`, and outlives the
//! commands, the engine and the containers (`velarx-monitor --pause RUN`,
//! named `velarx-pause`).  It watches nothing: it lives until it is stopped,
//! so whatever removes the run directory of a store stops it first
//! ([`stop`], through the pid recorded there), as `system reset` does.
//! Which namespaces they are and which process keeps them is this module's
//! alone (`state`, in `<run>/ns`); the callers only [`join`] the pair,
//! [`keep`] the one they are in, or [`stop`] it.
//!
//! A process joins the pair, before it has a thread (`setns(CLONE_NEWUSER)`
//! needs a single thread), by the file handles of the namespaces
//! (`open_by_handle_at`) first, else through `/proc/PID/ns` of the pause
//! process; either way what it opens is compared with the recorded identity
//! (device, inode, handle), so a recycled pid is never joined.  Since Linux
//! 7.0 (and 6.18.50, 6.19.y) the kernel opens the handle of a namespace only
//! for a process that is in it already or for root of the initial user
//! namespace, so the rootless owner outside takes the second way there.
//!
//! A process joins under the shared lock of the record, from its read of
//! the record until it is in the namespaces.  When no pause process lives,
//! under the lock of the record (which waits for those that join): any
//! process that lives in the recorded user namespace (a monitor, the
//! engine service, a shell of `velarx unshare`, a command that joined it,
//! found in `/proc`) is the way in, as podman rejoins its containers when
//! its pause process is gone, and a new pause process is started there (in
//! a new mount namespace of the user namespace when no process is in the
//! recorded one any more); when none does, a new pair is made, with a new
//! pause process.  No process is recorded for this: every one that joined
//! is in the namespaces, and the search finds it.  A process that keeps
//! namespaces of its own ([`keep`]) takes the record only when there is
//! none (a reset forgot it); with another pair recorded it stays apart.

mod state;

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use tracing::debug;
use velarx_nsid::{own, Kind, NamespaceId};

use super::rootless::write_maps;
use state::Pause;

/// The name the pause process gives itself (`comm`, what `ps` and `pgrep`
/// show).
pub const PAUSE_NAME: &str = "velarx-pause";

/// The argument of `velarx-monitor` that makes it the pause process.
pub const PAUSE_ARG: &str = "--pause";

fn context(what: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// The namespaces of this process.
struct Here {
    user: NamespaceId,
    mnt: NamespaceId,
}

impl Here {
    fn read() -> io::Result<Self> {
        Ok(Self {
            user: own(Kind::User)?,
            mnt: own(Kind::Mnt)?,
        })
    }

    fn is(&self, pair: &state::Pair) -> bool {
        pair.is(&self.user, &self.mnt)
    }
}

/// Make the mounts of this namespace slaves (`mount --make-rslave /`): the
/// mounts and unmounts of the host reach the namespace (a disk mounted
/// under /mnt after the namespace was made, an automounted home), what the
/// processes of the namespace mount never reaches the host or anyone else.
fn isolate_mounts() -> io::Result<()> {
    rustix::mount::mount_change(
        "/",
        rustix::mount::MountPropagationFlags::DOWNSTREAM
            | rustix::mount::MountPropagationFlags::REC,
    )
    .map_err(|e| context("make the mounts slaves of the host's", e.into()))
}

/// The process that writes the id maps of the user namespace this one is
/// about to make: it has to be outside of it (newuidmap and newgidmap
/// refuse the process of the namespace itself), so it is forked before.
struct MapWriter {
    pid: libc::pid_t,
    go: std::fs::File,
    /// What the writer says when it fails (what the helper said).
    why: std::fs::File,
}

impl MapWriter {
    fn start() -> io::Result<Self> {
        let (go_r, go_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        let (why_r, why_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        let parent = std::process::id();
        let pid = match velarx_sys::process::fork_single_threaded("the id map writer")? {
            velarx_sys::process::Fork::Parent(pid) => pid,
            velarx_sys::process::Fork::Child(_) => {
                // (the write end is the parent's alone: when it dies, or
                // gives up before its namespace is made, the read ends)
                drop(go_w);
                drop(why_r);
                let mut go = std::fs::File::from(go_r);
                let mut byte = [0u8; 1];
                let ok = go.read(&mut byte).is_ok_and(|n| n == 1)
                    && match write_maps(parent) {
                        Ok(()) => true,
                        Err(e) => {
                            let _ = std::fs::File::from(why_w).write_all(e.to_string().as_bytes());
                            false
                        }
                    };
                // leave the child without running the parent's destructors
                velarx_sys::process::exit_now(if ok { 0 } else { 1 });
            }
        };
        Ok(Self {
            pid,
            go: std::fs::File::from(go_w),
            why: std::fs::File::from(why_r),
        })
    }

    /// The parent is in its namespace: write the maps, wait for the result.
    fn write(mut self) -> io::Result<()> {
        let told = self.go.write_all(&[1]);
        drop(self.go);
        let status = velarx_sys::process::wait_exit_code(self.pid)?;
        told?;
        if status == 0 {
            return Ok(());
        }
        // (the writer has ended: its end of the pipe is closed)
        let mut why = String::new();
        let _ = self.why.read_to_string(&mut why);
        Err(io::Error::other(if why.is_empty() {
            "cannot set the id maps of the namespace".to_string()
        } else {
            format!("cannot set the id maps of the namespace: {}", why.trim())
        }))
    }
}

/// Become root of new user and mount namespaces.
fn make_user_and_mount_namespaces() -> io::Result<()> {
    let maps = MapWriter::start()?;
    if let Err(e) = velarx_sys::ns::unshare(
        rustix::thread::UnshareFlags::NEWUSER | rustix::thread::UnshareFlags::NEWNS,
    ) {
        drop(maps.go);
        let _ = velarx_sys::process::wait_exit_code(maps.pid);
        return Err(context("cannot create a user namespace", e));
    }
    maps.write()?;
    isolate_mounts()
}

/// Make a new mount namespace in the user namespace this process is in.
fn make_mount_namespace() -> io::Result<()> {
    velarx_sys::ns::unshare(rustix::thread::UnshareFlags::NEWNS)
        .map_err(|e| context("cannot create a mount namespace", e))?;
    isolate_mounts()
}

/// Join the user namespace `user` (unless this process is in it already:
/// a process may not join its own, `EINVAL`) and, when given, the mount
/// namespace `mnt` of it, else a new one.
fn enter_namespaces(user: &OwnedFd, mnt: Option<&OwnedFd>) -> io::Result<()> {
    match mnt {
        Some(mnt) => velarx_nsid::join_user_and_mount(user.as_fd(), mnt.as_fd()),
        None => {
            velarx_nsid::join_user(user.as_fd())?;
            make_mount_namespace()
        }
    }
}

/// The namespaces of the recorded pair, opened: by their handles, else
/// through the pause process.  The error says why neither did.
fn open_recorded(pair: &state::Pair) -> io::Result<(OwnedFd, OwnedFd)> {
    let by_handle = match state::open_by_handles(pair) {
        Ok(fds) => return Ok(fds),
        Err(e) => e,
    };
    state::open_through_pause(pair).map_err(|e| {
        io::Error::other(format!(
            "the namespaces do not open by their handles ({by_handle}), nor through their pause process ({e})"
        ))
    })
}

/// A process of the recorded pair that lives, though its pause process does
/// not: any process in its user namespace (a monitor, the engine service,
/// a shell of `velarx unshare`, a command that joined it), found in
/// `/proc`.  Its user namespace, and its mount namespace when it is the
/// recorded one (such a process is taken first).  Every process that
/// joins the pair is in it before the lock of the record can be taken
/// ([`state::lock_shared`]), so under the lock none is missed.
fn find_member(pair: &state::Pair) -> Option<(OwnedFd, Option<OwnedFd>)> {
    let me = std::process::id() as i32;
    let mut found: Option<(OwnedFd, Option<OwnedFd>)> = None;
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        let Some(member) = state::open_member(pid, pair) else {
            continue;
        };
        if member.1.is_some() {
            return Some(member);
        }
        found.get_or_insert(member);
    }
    found
}

/// What the pause process is started as: `velarx-monitor --pause RUN` (the
/// run directory says, in `ps`, whose it is).
fn pause_command(run: &Path) -> Vec<OsString> {
    vec![
        velarx_base::spawn::binary().into_os_string(),
        PAUSE_ARG.into(),
        run.as_os_str().to_owned(),
    ]
}

/// Start the pause process in the namespaces of this process, `argv`: the
/// child of a child that ends at once, so it is nobody's child to wait for
/// (it is reparented), in a session of its own, in a scope of its own when
/// the manager of the user answers (it must not end with the unit or the
/// terminal of the command that happened to make the pair).
fn start_pause(argv: &[OsString]) -> io::Result<Pause> {
    let (pid_r, pid_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let middle = match velarx_sys::process::fork_single_threaded("the pause process")? {
        velarx_sys::process::Fork::Parent(pid) => pid,
        velarx_sys::process::Fork::Child(_) => {
            drop(pid_r);
            let mut cmd = std::process::Command::new(&argv[0]);
            cmd.args(&argv[1..])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .current_dir("/");
            // (a session of its own: no terminal, nor the end of one, reaches it)
            // (and the default action of every signal from the exec on:
            // what the command ignored, `SIGTERM` above all, is not the pause
            // process's to ignore)
            velarx_sys::spawn::pre_exec(&mut cmd, |child| {
                rustix::process::setsid()?;
                for sig in (1..=64).filter(|&s| s != libc::SIGKILL && s != libc::SIGSTOP) {
                    velarx_sys::signal::set_default(sig);
                }
                child.unblock_signals()
            });
            let code = match cmd.spawn() {
                Ok(child) => {
                    let mut w = std::fs::File::from(pid_w);
                    i32::from(w.write_all(child.id().to_string().as_bytes()).is_err())
                }
                Err(e) => {
                    let _ = std::fs::File::from(pid_w).write_all(format!("!{e}").as_bytes());
                    1
                }
            };
            velarx_sys::process::exit_now(code);
        }
    };
    drop(pid_w);
    let mut said = String::new();
    let read = std::fs::File::from(pid_r).read_to_string(&mut said);
    let waited = velarx_sys::process::wait_exit_code(middle);
    let what = argv[0].to_string_lossy();
    let pause = said.parse().ok().and_then(Pause::of);
    let checked = read.and(waited).and_then(|_| {
        if let Some(e) = said.strip_prefix('!') {
            return Err(io::Error::other(format!(
                "cannot start the pause process ({what}): {e}"
            )));
        }
        pause.ok_or_else(|| {
            io::Error::other(format!(
                "cannot start the pause process ({what}), or it ended at once"
            ))
        })
    });
    let pause = match checked {
        Ok(pause) => pause,
        Err(e) => {
            // (one that was started and is not returned would live on, named
            // by nothing)
            if let Some(pause) = pause {
                state::kill_pause(pause);
            }
            return Err(e);
        }
    };
    debug!("the pause process of the namespaces is {}", pause.pid);
    Ok(pause)
}

/// The name of the scope of the pause process `pid`, without the `.scope`
/// that `start_scope` adds: `velarx-pause-PID.scope`.
fn scope_name(pid: i32) -> String {
    format!("velarx-pause-{pid}")
}

/// Put the pause process `pid` in a scope of its own of the manager of the
/// user, when one answers (it stays in the caller's cgroup otherwise).
fn in_own_scope(pid: i32) -> io::Result<()> {
    if !velarx_wire::sdbus::scope_manager_answers().unwrap_or(false) {
        return Ok(());
    }
    velarx_wire::sdbus::system_manager()
        .map_err(io::Error::other)
        .and_then(|system| {
            velarx_wire::sdbus::start_scope(
                system,
                &scope_name(pid),
                "velarx rootless namespaces",
                &[pid as u32],
                false,
                None,
                false,
            )
        })
        .map_err(|e| context("cannot put the pause process in a scope of its own", e))
}

/// Start a pause process of the run directory `run` in the namespaces of
/// this process and record them.
fn record_here(run: &Path, pause: &[OsString]) -> io::Result<Pause> {
    let dir = state::dir(run);
    let pause = start_pause(pause)?;
    let recorded = Here::read().and_then(|here| {
        state::write(
            &dir,
            &state::Pair {
                user: here.user,
                mnt: here.mnt,
                pause,
            },
        )
    });
    if recorded.is_err() {
        // (a pause process that nothing names would live on beside the one
        // the next command starts)
        state::kill_pause(pause);
    }
    recorded.map(|()| pause)
}

/// Whether the pause process of `pair` lives.
fn pause_lives(pair: &state::Pair) -> bool {
    state::open_through_pause(pair).is_ok()
}

/// What [`enter`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// It was in the pair already
    Inside,
    /// It joined the pair by the handles of its namespaces or through its
    /// pause process
    Joined,
    /// It joined through another process of the pair, whose pause process
    /// was gone, and started a pause process
    Rejoined,
    /// It made the pair and its pause process
    Made,
    /// It kept the namespaces it was in, starting a pause process for them
    Kept,
    /// It stays in namespaces of its own, not the recorded pair's, which
    /// lives on in other processes
    Apart,
}

/// What [`enter`] did, and the pause process it started, if it did: it is
/// put in a scope of its own once the lock of the record is let go.
#[derive(Debug)]
struct Entered {
    way: Way,
    started: Option<Pause>,
}

/// Put this process in the pair of the run directory `run`, absolute (the
/// pause process and the namespaces joined have `/` as their working
/// directory; `keep`: keep the namespaces it is in), with `pause` the
/// command of a new pause process.
fn enter(run: &Path, pause: &[OsString], keep: bool) -> io::Result<Entered> {
    let dir = state::dir(run);
    let cwd =
        std::env::current_dir().map_err(|e| context("cannot read the working directory", e))?;
    let back = |way: Way, started: Option<Pause>| -> io::Result<Entered> {
        if way != Way::Inside && way != Way::Kept && way != Way::Apart {
            // (a mount namespace joined or made is at its root: back to
            // where the command was run)
            std::env::set_current_dir(&cwd).map_err(|e| {
                context(
                    &format!("cannot go back to {} in the namespaces", cwd.display()),
                    e,
                )
            })?;
            // Joining a user namespace makes the process not dumpable: its
            // /proc/self would be the owner's no more.
            let _ =
                rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::Dumpable);
        }
        Ok(Entered { way, started })
    };
    // Under the shared lock first: a process that joins a pair whose pause
    // process lives writes nothing and waits for no other that joins.
    {
        let _shared = state::lock_shared(&dir)?;
        let here = Here::read()?;
        if let Some(pair) = state::read(&dir)? {
            if here.is(&pair) {
                if pause_lives(&pair) {
                    return back(Way::Inside, None);
                }
            } else if keep {
                return back(Way::Apart, None);
            } else if let Ok((user, mnt)) = open_recorded(&pair) {
                enter_namespaces(&user, Some(&mnt))?;
                if pause_lives(&pair) {
                    return back(Way::Joined, None);
                }
                // (joined by the handles, the pause process gone: it is
                // started again below, from inside)
            }
        }
    }
    let _lock = state::lock(&dir)?;
    let here = Here::read()?;
    let (way, started) = match state::read(&dir)? {
        Some(pair) if here.is(&pair) => {
            if pause_lives(&pair) {
                (Way::Inside, None)
            } else {
                (Way::Kept, Some(record_here(run, pause)?))
            }
        }
        // (another pair is recorded: this process, in namespaces of its own,
        // a shell started before a reset, does not take the record from
        // it, whose processes may live on, which it cannot see from its
        // namespaces; it stays where it is, unrecorded)
        Some(_) if keep => (Way::Apart, None),
        Some(pair) => match open_recorded(&pair) {
            Ok((user, mnt)) => {
                enter_namespaces(&user, Some(&mnt))?;
                let started = match pause_lives(&pair) {
                    true => None,
                    false => Some(record_here(run, pause)?),
                };
                (Way::Joined, started)
            }
            Err(e) => {
                debug!("the recorded namespaces: {e}");
                match find_member(&pair) {
                    Some((user, mnt)) => {
                        enter_namespaces(&user, mnt.as_ref())?;
                        (Way::Rejoined, Some(record_here(run, pause)?))
                    }
                    None => {
                        make_user_and_mount_namespaces()?;
                        (Way::Made, Some(record_here(run, pause)?))
                    }
                }
            }
        },
        None if keep => (Way::Kept, Some(record_here(run, pause)?)),
        None => {
            make_user_and_mount_namespaces()?;
            (Way::Made, Some(record_here(run, pause)?))
        }
    };
    back(way, started)
}

/// [`enter`], then the pause process it started, if it did, in a scope of
/// its own, out of the lock of the record (a call to the manager): one that
/// cannot be moved there is killed, and the error returned.
fn enter_and_scope(run: &Path, keep: bool) -> io::Result<Way> {
    let run = std::path::absolute(run)?;
    let entered = enter(&run, &pause_command(&run), keep)?;
    if let Some(pause) = entered.started {
        if let Err(e) = in_own_scope(pause.pid) {
            state::kill_pause(pause);
            return Err(e);
        }
    }
    Ok(entered.way)
}

/// Put this process in the user and mount namespaces of the rootless user
/// of the store whose run directory is `run`, making them (and the pause
/// process that keeps them until it is stopped, [`stop`]) when none live.
/// Before any thread is started.
pub fn join(run: &Path) -> io::Result<()> {
    let way = enter_and_scope(run, false)?;
    debug!("the namespaces of the rootless user: {way:?}");
    super::rootless::set_joined();
    Ok(())
}

/// The user and mount namespaces of the rootless user of the store whose
/// run directory is `run`, opened as [`join`] opens them (by their handles,
/// else through the pause process), for a process that joins them through
/// one that is in them (velarx-build, through the engine, with
/// `velarx_nsid::join_user_and_mount`): none when no pair is recorded (the
/// store of root).
pub fn namespaces(run: &Path) -> io::Result<Option<(OwnedFd, OwnedFd)>> {
    let dir = state::dir(run);
    let _shared = state::lock_shared(&dir)?;
    state::read(&dir)?
        .map(|pair| open_recorded(&pair))
        .transpose()
}

/// This process is in the namespaces of the rootless user (it was started
/// in them, or an engine that was there was executed again): make sure a
/// pause process keeps them when no other pair is recorded with one.
pub fn keep(run: &Path) -> io::Result<()> {
    let way = enter_and_scope(run, true)?;
    if way == Way::Apart {
        tracing::warn!(
            "this process is not in the namespaces of the store, which live on in other processes: \
             its containers are not those of the other commands"
        );
    }
    debug!("the namespaces of the rootless user: {way:?}");
    Ok(())
}

/// Stop the pause process of the namespaces of `run` and forget them: they
/// end with the last process in them, and the next command makes a new
/// pair.  Whatever removes the run directory calls it first (`system
/// reset`): nothing else ends the pause process.  Whether a pause process
/// was asked to end.
pub fn stop(run: &Path) -> io::Result<bool> {
    let dir = state::dir(run);
    let _lock = state::lock(&dir)?;
    let Some(pair) = state::read(&dir)? else {
        return Ok(false);
    };
    let stopped = state::stop_pause(&pair)?;
    state::remove(&dir)?;
    Ok(stopped)
}

/// The pause process (`velarx-monitor --pause RUN`): it holds the
/// namespaces it was started in by living in them, and does nothing else.
/// No thread, a session of its own, the root as its directory, no
/// descriptor but the standard ones; the signals of a terminal, of a
/// session and the user's are ignored.  It ends with `SIGTERM` (and
/// `SIGKILL`) only: [`stop`].
pub fn pause_main(startup: &velarx_sys::fd::Startup) -> ! {
    startup.close_from(3);
    let _ = rustix::process::setsid();
    let _ = std::env::set_current_dir("/");
    // (what its starter ignored or blocked is not inherited: `SIGTERM` must
    // end it whatever started it)
    let all: Vec<i32> = (1..=64)
        .filter(|&s| s != libc::SIGKILL && s != libc::SIGSTOP)
        .collect();
    for &sig in &all {
        velarx_sys::signal::set_default(sig);
    }
    let _ = velarx_sys::signal::unblock(&all);
    for sig in [
        libc::SIGHUP,
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
        libc::SIGPIPE,
        libc::SIGALRM,
        libc::SIGTSTP,
        libc::SIGTTIN,
        libc::SIGTTOU,
    ] {
        velarx_sys::signal::ignore(sig);
    }
    let _ = rustix::thread::set_name(c"velarx-pause");
    // (SIGTERM keeps its default action: the end of the process)
    loop {
        rustix::event::pause();
    }
}

#[cfg(test)]
mod tests;
