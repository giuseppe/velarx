// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::path::PathBuf;
use velarx_base::testing::in_child;

/// The pause process of the tests: a process that lives in the namespaces
/// until it is stopped (the monitor binary is not built by these tests).
fn pause() -> Vec<OsString> {
    vec!["sleep".into(), "1000".into()]
}

/// The writer of the id maps ends when its parent goes away without asking
/// for them (killed, or its namespace could not be made): it holds no write
/// end of its own pipe.
#[test]
fn the_map_writer_ends_with_a_parent_that_did_not_ask() {
    in_child(|| {
        let maps = MapWriter::start().unwrap();
        let pid = maps.pid;
        drop(maps.go);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(velarx_sys::process::wait_exit_code(pid)));
        let status = rx.recv_timeout(std::time::Duration::from_secs(10));
        if status.is_err() {
            let _ = velarx_sys::process::kill(pid, libc::SIGKILL);
        }
        assert_eq!(
            status.ok().and_then(Result::ok),
            Some(1),
            "the writer ended"
        );
    });
}

struct Forked {
    pid: libc::pid_t,
    report: std::fs::File,
    done: std::fs::File,
}

fn pipe() -> (std::fs::File, std::fs::File) {
    let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    (std::fs::File::from(r), std::fs::File::from(w))
}

/// Fork a child that waits for `go` (when given), runs `body`, writes its
/// result to the report and stays alive until a byte comes on the `done`
/// pipe (a sibling forked later holds copies of its ends, so the end of the
/// pipe says nothing).
fn fork_holding(go: Option<&std::fs::File>, body: impl FnOnce() -> String) -> Forked {
    let (report_r, report_w) = pipe();
    let (done_r, done_w) = pipe();
    let go = go.map(|g| g.try_clone().unwrap());
    let pid = match velarx_sys::process::fork_single_threaded("the test").unwrap() {
        velarx_sys::process::Fork::Parent(pid) => pid,
        velarx_sys::process::Fork::Child(_) => {
            drop((report_r, done_w));
            let mut byte = [0u8; 1];
            if let Some(mut g) = go {
                let _ = g.read(&mut byte);
            }
            let text = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body))
                .unwrap_or_else(|_| "panicked".into());
            let mut report = report_w;
            let _ = writeln!(report, "{text}");
            let _ = (&done_r).read(&mut byte);
            velarx_sys::process::exit_now(0);
        }
    };
    drop((report_w, done_r));
    Forked {
        pid,
        report: report_r,
        done: done_w,
    }
}

impl Forked {
    /// What the body returned.
    fn result(&mut self) -> String {
        use std::io::BufRead;
        let mut text = String::new();
        std::io::BufReader::new(&self.report)
            .read_line(&mut text)
            .unwrap();
        text.trim().to_string()
    }

    /// Let it leave, and wait for it.
    fn finish(mut self) {
        self.done.write_all(&[1]).unwrap();
        assert_eq!(velarx_sys::process::wait_exit_code(self.pid).unwrap(), 0);
    }
}

/// The user and mount namespaces of this process, as "user mnt" (the
/// inode number and the handle: an inode number is given again).
fn here_now() -> String {
    let id = |kind| {
        let id = own(kind).unwrap();
        let handle = id.handle.as_ref().map_or(String::new(), |h| {
            h.bytes.iter().map(|b| format!("{b:02x}")).collect()
        });
        format!("{}-{handle}", id.ino)
    };
    format!("{} {}", id(Kind::User), id(Kind::Mnt))
}

/// Whether this host lets a process make a user namespace.
fn can_make_a_user_namespace() -> bool {
    let mut probe = fork_holding(None, || {
        velarx_sys::ns::unshare(rustix::thread::UnshareFlags::NEWUSER)
            .is_ok()
            .to_string()
    });
    let ok = probe.result() == "true";
    probe.finish();
    ok
}

/// A run directory (not a tmpfs of the test's: any directory will do).
fn scratch_run() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let run = dir.path().join("run");
    (dir, run)
}

fn enter_and_report(run: &Path, keep: bool) -> String {
    match enter(run, &pause(), keep) {
        Ok(entered) => format!("{:?} {}", entered.way, here_now()),
        Err(e) => format!("error: {e}"),
    }
}

/// The namespaces part of a report.
fn ns(report: &str) -> &str {
    report.split_once(' ').map_or(report, |(_, ns)| ns)
}

/// The pause process recorded in `run`.
fn recorded_pause(run: &Path) -> i32 {
    state::read(&state::dir(run)).unwrap().unwrap().pause.pid
}

fn kill_and_wait(pid: i32) {
    let pidfd = velarx_sys::pidfd::open(pid).unwrap();
    velarx_sys::process::kill(pid, libc::SIGKILL).unwrap();
    velarx_sys::pidfd::wait_ended(&pidfd).unwrap();
}

/// Of processes that start together one makes the namespaces and the
/// others join them, under the lock of the record: one pair, one pause
/// process, which outlives them all.
#[test]
fn processes_that_start_together_share_one_pair() {
    in_child(|| {
        if !can_make_a_user_namespace() {
            eprintln!("skipped: no user namespaces here");
            return;
        }
        let (_dir, run) = scratch_run();
        let (go_r, mut go_w) = pipe();
        let mut all: Vec<Forked> = (0..4)
            .map(|_| {
                let run = run.clone();
                fork_holding(Some(&go_r), move || enter_and_report(&run, false))
            })
            .collect();
        go_w.write_all(&[1; 4]).unwrap();
        let results: Vec<String> = all.iter_mut().map(Forked::result).collect();
        assert!(
            results.iter().all(|r| !r.starts_with("error")),
            "{results:?}"
        );
        assert!(
            results.windows(2).all(|w| ns(&w[0]) == ns(&w[1])),
            "one user and one mount namespace: {results:?}"
        );
        assert_eq!(
            results.iter().filter(|r| r.starts_with("Made ")).count(),
            1,
            "{results:?}"
        );
        for f in all {
            f.finish();
        }
        // (in a session of its own, which it leads)
        let pause = rustix::process::Pid::from_raw(recorded_pause(&run)).unwrap();
        assert_eq!(rustix::process::getsid(Some(pause)).unwrap(), pause);
        // (the pause process keeps the pair: a later process joins it)
        let mut later = fork_holding(None, {
            let run = run.clone();
            move || enter_and_report(&run, false)
        });
        let joined = later.result();
        assert_eq!(ns(&joined), ns(&results[0]), "{joined}");
        assert!(joined.starts_with("Joined "), "{joined}");
        later.finish();
        assert!(stop(&run).unwrap());
        assert!(!stop(&run).unwrap(), "stopped and forgotten");
    });
}

/// A process in the pair is in it: nothing to do, nothing written; it opens
/// its namespaces by their handles where the kernel gives them (the way a
/// kernel without d2324a9317f0 gives the owner outside them as well).
#[test]
fn a_process_in_the_pair_stays_and_opens_it_by_its_handles() {
    in_child(|| {
        if !can_make_a_user_namespace() {
            eprintln!("skipped: no user namespaces here");
            return;
        }
        let (_dir, run) = scratch_run();
        let mut p = fork_holding(None, {
            let run = run.clone();
            move || {
                let made = enter_and_report(&run, false);
                let again = enter_and_report(&run, false);
                let pair = state::read(&state::dir(&run)).unwrap().unwrap();
                let handles = match state::open_by_handles(&pair) {
                    Ok((u, m)) => pair.is(
                        &velarx_nsid::id_of(u.as_fd()).unwrap(),
                        &velarx_nsid::id_of(m.as_fd()).unwrap(),
                    ),
                    Err(e) => e.kind() == io::ErrorKind::NotFound && pair.user.handle.is_none(),
                };
                format!("{made}|{again}|{handles}")
            }
        });
        let r = p.result();
        let parts: Vec<&str> = r.split('|').collect();
        assert!(parts[0].starts_with("Made "), "{r}");
        assert!(parts[1].starts_with("Inside "), "{r}");
        assert_eq!(ns(parts[0]), ns(parts[1]));
        assert_eq!(parts[2], "true", "{r}");
        p.finish();
        stop(&run).unwrap();
    });
}

/// From outside the pair a process joins it whichever way the kernel
/// allows: its handles, else (a kernel with d2324a9317f0, where the
/// handles of the test process give `ESTALE`) the pause process.
#[test]
fn a_process_outside_joins_by_the_handles_or_through_the_pause_process() {
    in_child(|| {
        if !can_make_a_user_namespace() {
            eprintln!("skipped: no user namespaces here");
            return;
        }
        let (_dir, run) = scratch_run();
        let mut first = fork_holding(None, {
            let run = run.clone();
            move || enter_and_report(&run, false)
        });
        let made = first.result();
        first.finish();
        let dir = state::dir(&run);
        let pair = state::read(&dir).unwrap().unwrap();
        let by_handles = state::open_by_handles(&pair);
        let through = state::open_through_pause(&pair);
        assert!(through.is_ok(), "{through:?}");
        eprintln!(
            "the handles from outside: {:?}",
            by_handles.as_ref().map(|_| ())
        );
        let mut second = fork_holding(None, {
            let run = run.clone();
            move || enter_and_report(&run, false)
        });
        let joined = second.result();
        second.finish();
        assert_eq!(
            ns(&joined),
            ns(&made),
            "{joined} (by handles: {by_handles:?})"
        );
        stop(&run).unwrap();
    });
}

/// A pause process that was killed while a process of the pair lives (the
/// monitor of a container, by its pid file): the next process joins the
/// pair through it and starts a new pause process; with no such process it
/// makes a new pair.  A record whose pid is another process's now (the same
/// pid, another start time) is not taken for the pause process.
#[test]
fn a_killed_pause_process_is_replaced_in_the_pair_that_lives() {
    in_child(|| {
        if !can_make_a_user_namespace() {
            eprintln!("skipped: no user namespaces here");
            return;
        }
        let (_dir, run) = scratch_run();
        // (a process of the pair: it joins and stays)
        let mut monitor = fork_holding(None, {
            let run = run.clone();
            move || enter_and_report(&run, false)
        });
        // (recorded nowhere but in /proc: a command that joined, whose
        // monitor has not written its pid file yet, is as much a member)
        let made = monitor.result();
        let first_pause = recorded_pause(&run);
        kill_and_wait(first_pause);

        let mut next = fork_holding(None, {
            let run = run.clone();
            move || enter_and_report(&run, false)
        });
        let r = next.result();
        next.finish();
        assert!(r.starts_with("Rejoined "), "{r}");
        assert_eq!(ns(&r), ns(&made), "the pair of the container");
        let second_pause = recorded_pause(&run);
        assert_ne!(second_pause, first_pause);

        // (the pid recorded with another start time: not the pause process)
        let dir = state::dir(&run);
        let mut pair = state::read(&dir).unwrap().unwrap();
        pair.pause.start += 1;
        state::write(&dir, &pair).unwrap();
        let mut again = fork_holding(None, {
            let run = run.clone();
            move || enter_and_report(&run, false)
        });
        let r = again.result();
        again.finish();
        assert!(r.starts_with("Rejoined "), "{r}");
        assert_eq!(ns(&r), ns(&made));
        kill_and_wait(second_pause);

        // nothing of the pair lives: a new one
        let third = recorded_pause(&run);
        kill_and_wait(third);
        monitor.finish();
        let mut last = fork_holding(None, {
            let run = run.clone();
            move || enter_and_report(&run, false)
        });
        let r = last.result();
        last.finish();
        assert!(r.starts_with("Made "), "{r}");
        assert_ne!(ns(&r), ns(&made));
        stop(&run).unwrap();
    });
}

/// A process that is in namespaces of its own (started in them, an engine
/// executed again after a reset) keeps them when nothing is recorded, with
/// a pause process; it leaves a recorded pair whose pause process lives.
#[test]
fn a_process_keeps_the_namespaces_it_is_in_when_none_are_recorded() {
    in_child(|| {
        if !can_make_a_user_namespace() {
            eprintln!("skipped: no user namespaces here");
            return;
        }
        let (_dir, run) = scratch_run();
        let mut p = fork_holding(None, {
            let run = run.clone();
            move || {
                let made = enter_and_report(&run, false);
                // (a reset: the pause process is stopped and forgotten)
                let stopped = stop(&run).map_or_else(|e| e.to_string(), |s| s.to_string());
                let kept = enter_and_report(&run, true);
                let still = enter_and_report(&run, true);
                format!("{made}|{stopped}|{kept}|{still}")
            }
        });
        let r = p.result();
        p.finish();
        let parts: Vec<&str> = r.split('|').collect();
        assert_eq!(parts[1], "true", "{r}");
        assert!(parts[2].starts_with("Kept "), "{r}");
        assert_eq!(ns(parts[2]), ns(parts[0]));
        assert!(parts[3].starts_with("Inside "), "{r}");
        let mut joined = fork_holding(None, {
            let run = run.clone();
            move || enter_and_report(&run, false)
        });
        let j = joined.result();
        joined.finish();
        assert_eq!(ns(&j), ns(parts[0]), "the pair kept is the one joined");
        stop(&run).unwrap();
    });
}

/// The processes whose command line is `argv`.
fn processes_running(argv: &[OsString]) -> Vec<i32> {
    let mut want = Vec::new();
    for a in argv {
        want.extend_from_slice(a.as_encoded_bytes());
        want.push(0);
    }
    (std::fs::read_dir("/proc").unwrap().flatten())
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c == want))
        .filter(|pid| {
            // (one that ended and is not reaped yet is no pause process)
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|s| !s.rsplit_once(") ").is_some_and(|(_, r)| r.starts_with('Z')))
        })
        .collect()
}

/// A pause process whose record cannot be written is stopped: none is left
/// that nothing names, for the next command to start another beside it.
#[test]
fn a_pause_process_that_is_not_recorded_is_stopped() {
    // (a process with one thread starts the pause process)
    in_child(|| {
        let (_dir, run) = scratch_run();
        // (the file the record is written to first is a directory)
        let dir = state::dir(&run);
        std::fs::create_dir_all(dir.join(".pair.tmp")).unwrap();
        let argv: Vec<OsString> = vec!["sleep".into(), "1003".into()];
        let made = enter(&run, &argv, true);
        let e = made.expect_err("the record cannot be written");
        assert!(e.to_string().contains("pair"), "{e}");
        // (killed, not waited for: its end is waited for here)
        for pid in processes_running(&argv) {
            if let Ok(pidfd) = velarx_sys::pidfd::open(pid) {
                assert!(
                    velarx_sys::pidfd::wait_exit(&pidfd, std::time::Duration::from_secs(30))
                        .unwrap(),
                    "the pause process {pid} was not killed"
                );
            }
        }
        assert!(state::read(&dir).unwrap().is_none(), "nothing recorded");
    });
}

/// The scope of the pause process is `velarx-pause-PID.scope`: the name
/// given to the manager has no `.scope` (`start_scope` adds it).
#[test]
fn the_scope_of_the_pause_process_is_named_once() {
    assert_eq!(format!("{}.scope", scope_name(42)), "velarx-pause-42.scope");
}

/// A process in the user namespace of the pair and another mount namespace
/// (a command in a rootless container, under nsenter) joins the mount
/// namespace of the pair: the user namespace is its own already.
#[test]
fn a_process_in_the_user_namespace_joins_the_mount_namespace() {
    in_child(|| {
        if !can_make_a_user_namespace() {
            eprintln!("skipped: no user namespaces here");
            return;
        }
        let (_dir, run) = scratch_run();
        let mut p = fork_holding(None, {
            let run = run.clone();
            move || {
                let made = enter_and_report(&run, false);
                // (another mount namespace of the same user namespace)
                make_mount_namespace().unwrap();
                let apart = here_now();
                let joined = enter_and_report(&run, false);
                format!("{made}|{apart}|{joined}")
            }
        });
        let r = p.result();
        p.finish();
        let parts: Vec<&str> = r.split('|').collect();
        assert!(parts[0].starts_with("Made "), "{r}");
        assert_ne!(parts[1], ns(parts[0]), "{r}");
        assert!(parts[2].starts_with("Joined "), "{r}");
        assert_eq!(ns(parts[2]), ns(parts[0]), "{r}");
        stop(&run).unwrap();
    });
}

/// A process that keeps namespaces of its own (a shell of `velarx unshare`
/// started before a reset) does not take the record from a pair whose
/// pause process is gone but which lives on in its processes.
#[test]
fn a_process_apart_leaves_the_record_of_a_pair_that_lives() {
    in_child(|| {
        if !can_make_a_user_namespace() {
            eprintln!("skipped: no user namespaces here");
            return;
        }
        let (_dir, run) = scratch_run();
        let mut member = fork_holding(None, {
            let run = run.clone();
            move || enter_and_report(&run, false)
        });
        let made = member.result();
        kill_and_wait(recorded_pause(&run));
        let before = state::read(&state::dir(&run)).unwrap();
        let mut apart = fork_holding(None, {
            let run = run.clone();
            move || {
                make_user_and_mount_namespaces().unwrap();
                enter_and_report(&run, true)
            }
        });
        let r = apart.result();
        apart.finish();
        assert!(r.starts_with("Apart "), "{r}");
        assert_ne!(ns(&r), ns(&made));
        assert_eq!(
            state::read(&state::dir(&run)).unwrap(),
            before,
            "the record stays"
        );
        member.finish();
        stop(&run).unwrap();
    });
}
