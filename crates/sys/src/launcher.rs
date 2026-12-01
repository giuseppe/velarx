// SPDX-License-Identifier: Apache-2.0
//! The programs a process that confines itself starts ([`Launcher`]): the
//! pre-installed plugins of NRI.
//!
//! The confined process cannot `execve`.  A process forked before the
//! confinement keeps an `O_PATH` descriptor of the directory of the programs
//! and starts the one it is asked for: its only command is "the program
//! number *i* of the list that was read when the helper started", so a
//! compromised confined process cannot make it run anything else.  The program
//! gets one end of a connected pair of sockets as its descriptor 3, the
//! three variables `NRI_PLUGIN_NAME`, `NRI_PLUGIN_IDX` and
//! `NRI_PLUGIN_SOCKET=3` and no other, `/dev/null` for its standard streams
//! and a session of its own; the other end of the pair goes back to the
//! caller as a descriptor.  The helper ends with the process that started it;
//! the programs end when their connection does.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};

/// A program of the directory, `NN-name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// The two digits.
    pub index: String,
    pub name: String,
    /// The name of the file.
    file: OsString,
}

impl Program {
    /// `NN-name`, as the file is called.
    pub fn id(&self) -> String {
        format!("{}-{}", self.index, self.name)
    }
}

/// The programs of `dir` that can be started: regular files with an
/// executable bit, owned by root or by this user, that neither group nor
/// others can write, in a directory that is neither, under directories
/// that are neither unless they are sticky (a plugin that anyone can
/// replace, or whose directory anyone can replace, is not a plugin of the
/// node).  A directory that is not there has none.  A file whose name is not two digits, a dash and a name of
/// letters, digits and `_ . + -` is an error that names it, as are a file
/// that is not trusted and a directory that is not.
pub fn scan(dir: &Path) -> io::Result<Vec<Program>> {
    let meta = match std::fs::metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let me = crate::process::effective_uid();
    let trusted_owner = |uid: u32| uid == 0 || uid == me;
    let invalid = |what: String| io::Error::new(io::ErrorKind::InvalidData, what);
    if !meta.is_dir() {
        return Err(invalid(format!("{} is not a directory", dir.display())));
    }
    if meta.mode() & 0o022 != 0 || !trusted_owner(meta.uid()) {
        return Err(invalid(format!(
            "{} must be owned by root and not writable by group or others",
            dir.display()
        )));
    }
    // (in a sticky directory only the owner of an entry may replace it)
    let real = std::fs::canonicalize(dir)?;
    for above in real.ancestors().skip(1) {
        let m = std::fs::metadata(above)?;
        if (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0) || !trusted_owner(m.uid()) {
            return Err(invalid(format!(
                "{} (above {}) must be owned by root and not writable by group or others",
                above.display(),
                dir.display()
            )));
        }
    }
    let mut programs = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file = entry.file_name();
        let shown = file.to_string_lossy().into_owned();
        let Some((index, name)) = shown.split_once('-') else {
            return Err(invalid(format!(
                "{shown}: a plugin is called NN-name (two digits, a dash, a name)"
            )));
        };
        let well_named = index.len() == 2
            && index.bytes().all(|b| b.is_ascii_digit())
            && !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'));
        if !well_named || file.to_str().is_none() {
            return Err(invalid(format!(
                "{shown}: a plugin is called NN-name (two digits, a dash, a name of letters, digits and _ . + -)"
            )));
        }
        // (the file itself, not what a link of it points to)
        let m = entry.metadata()?;
        if !m.is_file()
            || m.permissions().mode() & 0o111 == 0
            || m.mode() & 0o022 != 0
            || !trusted_owner(m.uid())
        {
            return Err(invalid(format!(
                "{shown}: a plugin is an executable file owned by root that group and others cannot write"
            )));
        }
        programs.push(Program {
            index: index.to_string(),
            name: name.to_string(),
            file,
        });
    }
    programs.sort_by_key(Program::id);
    Ok(programs)
}

/// The helper that starts the programs of a directory.
#[derive(Debug)]
pub struct Launcher {
    requests: std::sync::Mutex<OwnedFd>,
    programs: Vec<Program>,
}

impl Launcher {
    /// Start the helper for `programs`, which `scan` of `dir` returned (this
    /// process must have one thread).
    pub fn start(dir: &Path, programs: Vec<Program>) -> io::Result<Launcher> {
        let dirfd = open_dir(dir)?;
        let (ours, theirs) = pair()?;
        let parent = rustix::process::getpid();
        match crate::process::fork_single_threaded("the launcher")? {
            crate::process::Fork::Child(child) => {
                crate::signal::reset_handlers();
                // (the programs it starts are not its children to wait for)
                crate::signal::ignore(libc::SIGCHLD);
                child.close_all_but(&[theirs.as_raw_fd(), ours.as_raw_fd(), dirfd.as_raw_fd()]);
                // with the process that started it, even when that ended
                // before this was set
                let _ = rustix::process::set_parent_process_death_signal(Some(
                    rustix::process::Signal::KILL,
                ));
                if rustix::process::getppid() != Some(parent) {
                    crate::process::exit_now(0);
                }
                serve(&theirs, ours, (&dirfd, dir), &programs);
                crate::process::exit_now(0)
            }
            crate::process::Fork::Parent(_) => Ok(Launcher {
                requests: std::sync::Mutex::new(ours),
                programs,
            }),
        }
    }

    /// [`Launcher::start`] for the main thread of a test binary, which waits
    /// for the thread that runs the test.
    pub fn start_beside_idle_threads(dir: &Path, programs: Vec<Program>) -> io::Result<Launcher> {
        let dirfd = open_dir(dir)?;
        let (ours, theirs) = pair()?;
        let parent = rustix::process::getpid();
        let (raw, theirs_raw, dir_raw) = (ours.as_raw_fd(), theirs.as_raw_fd(), dirfd.as_raw_fd());
        let (listed, path) = (programs.clone(), dir.to_path_buf());
        crate::process::fork_beside_idle_threads(move |child| {
            crate::signal::reset_handlers();
            crate::signal::ignore(libc::SIGCHLD);
            child.close_all_but(&[theirs_raw, raw, dir_raw]);
            let _ = rustix::process::set_parent_process_death_signal(Some(
                rustix::process::Signal::KILL,
            ));
            if rustix::process::getppid() != Some(parent) {
                return 0;
            }
            // SAFETY: the child has its own copies of the three descriptors,
            // which the parent's `OwnedFd`s own there, and owns them here.
            let (ours, theirs, dirfd) = unsafe {
                use std::os::fd::FromRawFd;
                (
                    OwnedFd::from_raw_fd(raw),
                    OwnedFd::from_raw_fd(theirs_raw),
                    OwnedFd::from_raw_fd(dir_raw),
                )
            };
            serve(&theirs, ours, (&dirfd, &path), &listed);
            0
        })?;
        Ok(Launcher {
            requests: std::sync::Mutex::new(ours),
            programs,
        })
    }

    pub fn programs(&self) -> &[Program] {
        &self.programs
    }

    /// Start the program `index` of [`Launcher::programs`]: the end of the
    /// pair of sockets that is not its.
    pub fn launch(&self, index: usize) -> io::Result<UnixStream> {
        let n = u32::try_from(index).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        crate::scm::send(&*requests, &n.to_le_bytes(), &[])?;
        let mut reply = [0u8; 4];
        let got = crate::scm::recv(&*requests, &mut reply, 1, rustix::net::RecvFlags::empty())?;
        match got.fds.into_iter().next() {
            Some(fd) => Ok(UnixStream::from(fd)),
            None if got.bytes == 4 => Err(io::Error::from_raw_os_error(i32::from_le_bytes(reply))),
            None => Err(io::Error::other("the launcher is gone")),
        }
    }
}

fn open_dir(dir: &Path) -> io::Result<OwnedFd> {
    Ok(rustix::fs::open(
        dir,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?)
}

fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Start the program `program` of `dir`, with the socket `theirs` as its
/// descriptor 3.
fn start_program(
    dir: &OwnedFd,
    path: &Path,
    program: &Program,
    theirs: &OwnedFd,
) -> io::Result<()> {
    let file = rustix::fs::openat(
        dir,
        &program.file,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    // (the file that is opened is checked again: it was made another one
    // since the scan, or it is not the file that was scanned)
    let m = rustix::fs::fstat(&file)?;
    let me = crate::process::effective_uid();
    let mode = m.st_mode & 0o7777;
    let regular = m.st_mode & libc::S_IFMT == libc::S_IFREG;
    if !regular || mode & 0o111 == 0 || mode & 0o022 != 0 || !(m.st_uid == 0 || m.st_uid == me) {
        return Err(io::Error::from_raw_os_error(libc::EACCES));
    }
    // (by its path, so that a script finds itself again: a descriptor of the
    // file would be closed by then; the directory and those above it are
    // the node's, which only their owners may change (scan), and the file
    // is the one checked above)
    let mut cmd = Command::new(path);
    cmd.arg0(program.id())
        .env_clear()
        .env("NRI_PLUGIN_NAME", &program.name)
        .env("NRI_PLUGIN_IDX", &program.index)
        .env("NRI_PLUGIN_SOCKET", "3")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::exec::place_fds(&mut cmd, vec![(theirs.as_raw_fd(), 3)]);
    crate::exec::new_session(&mut cmd);
    // (the helper ignores SIGCHLD, and an ignored signal stays ignored
    // through execve: a plugin that waits for its children would not)
    // SAFETY: the closure runs in the child between fork and exec and only
    // calls signal with SIG_DFL, which is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            crate::signal::set_default(libc::SIGCHLD);
            Ok(())
        });
    }
    cmd.spawn().map(drop)
}

use std::os::unix::process::CommandExt as _;

/// The helper: start the program of each request, until the requests end.
fn serve(theirs: &OwnedFd, ours: OwnedFd, dir: (&OwnedFd, &Path), programs: &[Program]) {
    drop(ours);
    let mut request = [0u8; 4];
    // (an end of file: the process that started this is gone)
    while let Ok(got) = crate::scm::recv(theirs, &mut request, 0, rustix::net::RecvFlags::empty()) {
        if got.bytes != 4 {
            break;
        }
        let started = programs
            .get(u32::from_le_bytes(request) as usize)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))
            .and_then(|program| {
                let (mine, theirs_end) = pair_of_streams()?;
                start_program(dir.0, &dir.1.join(&program.file), program, &theirs_end)?;
                Ok(mine)
            });
        let reply = match started {
            Ok(mine) => crate::scm::send(theirs, &[0; 4], &[mine.as_fd()]),
            Err(e) => crate::scm::send(
                theirs,
                &e.raw_os_error().unwrap_or(libc::EIO).to_le_bytes(),
                &[],
            ),
        };
        if reply.is_err() {
            break;
        }
    }
}

/// A connected pair of stream sockets: what a plugin and the runtime talk
/// over.
fn pair_of_streams() -> io::Result<(OwnedFd, OwnedFd)> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use velarx_base::testing::write_script;

    fn dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    fn file(dir: &Path, name: &str, mode: u32, body: &str) {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn only_trusted_plugins_are_listed() {
        let d = dir();
        assert!(scan(&d.path().join("none")).unwrap().is_empty());
        assert!(scan(d.path()).unwrap().is_empty());
        file(d.path(), "20-b", 0o755, "");
        file(d.path(), "10-a.x_y+z", 0o700, "");
        let ids: Vec<String> = scan(d.path()).unwrap().iter().map(Program::id).collect();
        assert_eq!(ids, ["10-a.x_y+z", "20-b"]);
    }

    #[test]
    fn a_name_that_is_not_nn_name_is_an_error_that_names_it() {
        for bad in [
            "a", "1-a", "100-a", "ab-c", "10-", "10-a b", "10-é", "README",
        ] {
            let d = dir();
            file(d.path(), bad, 0o755, "");
            let e = scan(d.path()).unwrap_err();
            assert!(e.to_string().contains(bad), "{bad}: {e}");
        }
    }

    #[test]
    fn a_plugin_that_others_can_write_or_cannot_run_is_an_error() {
        for mode in [0o775, 0o757, 0o666, 0o644] {
            let d = dir();
            file(d.path(), "10-a", mode, "");
            assert!(scan(d.path()).is_err(), "{mode:o}");
        }
        // (a link is not the file: the link is not a regular file)
        let d = dir();
        file(d.path(), "target", 0o755, "");
        std::os::unix::fs::symlink("target", d.path().join("10-a")).unwrap();
        assert!(scan(d.path()).is_err());
        // (a directory that others write)
        let d = dir();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(scan(d.path()).is_err());
        // (a directory above it that others write: they could replace it;
        // a sticky one is not)
        let d = dir();
        let inner = d.path().join("plugins");
        std::fs::create_dir(&inner).unwrap();
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(scan(&inner).is_err());
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(scan(&inner).unwrap().is_empty());
    }

    /// The plugin gets its socket as the descriptor 3 and the three
    /// variables, nothing else of the environment, and no other descriptor.
    #[test]
    fn a_plugin_gets_a_socket_and_three_variables() {
        let d = dir();
        write_script(
            &d.path().join("10-probe"),
            "{ env; echo FDS=$(ls /proc/self/fd | tr '\\n' ' '); grep SigIgn /proc/self/status; } >&3\nexit 0",
        );
        let programs = scan(d.path()).unwrap();
        // (the main thread of a test binary waits for the thread of the test)
        let launcher = Launcher::start_beside_idle_threads(d.path(), programs).unwrap();
        let mut stream = launcher.launch(0).unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        let mut lines: Vec<&str> = out.lines().filter(|l| !l.starts_with("FDS=")).collect();
        lines.sort();
        // (a shell adds PWD, SHLVL and `_` to what it is given)
        let ours: Vec<&&str> = lines.iter().filter(|l| l.starts_with("NRI_")).collect();
        assert_eq!(
            ours,
            [
                &"NRI_PLUGIN_IDX=10",
                &"NRI_PLUGIN_NAME=probe",
                &"NRI_PLUGIN_SOCKET=3"
            ]
        );
        assert!(!out.contains("HOME=") && !out.contains("PATH=/"), "{out}");
        let fds = out.lines().find(|l| l.starts_with("FDS=")).unwrap();
        // 0, 1, 2 and the socket 3 (and the one `ls` reads the list with)
        let open: Vec<u32> = fds["FDS=".len()..]
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        assert!(open.contains(&3) && open.iter().all(|n| *n <= 4), "{fds}");
        // SIGCHLD, which the helper ignores, is not ignored by the plugin
        let ignored = out.lines().find(|l| l.starts_with("SigIgn:")).unwrap();
        let mask = u64::from_str_radix(ignored["SigIgn:".len()..].trim(), 16).unwrap();
        assert_eq!(mask & (1 << (libc::SIGCHLD - 1)), 0, "{ignored}");
    }

    #[test]
    fn a_program_that_is_not_in_the_list_is_not_started() {
        let d = dir();
        write_script(&d.path().join("10-a"), "exit 0");
        let launcher =
            Launcher::start_beside_idle_threads(d.path(), scan(d.path()).unwrap()).unwrap();
        assert_eq!(
            launcher.launch(1).unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
        assert_eq!(
            launcher.launch(usize::MAX).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    /// The list is the one of the start: a file that was made writable by
    /// others, or a program that cannot run, since then is not started.
    #[test]
    fn a_file_that_changed_since_the_scan_is_not_started() {
        let d = dir();
        write_script(&d.path().join("10-a"), "exit 0");
        let launcher =
            Launcher::start_beside_idle_threads(d.path(), scan(d.path()).unwrap()).unwrap();
        std::fs::set_permissions(
            d.path().join("10-a"),
            std::fs::Permissions::from_mode(0o757),
        )
        .unwrap();
        assert_eq!(
            launcher.launch(0).unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
    }
}
