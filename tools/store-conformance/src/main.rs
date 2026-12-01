// SPDX-License-Identifier: Apache-2.0
//! The cases a store of several engines has to pass
//! (`velarx_graph::conformance::tenants`), run against a store in another
//! process:
//!
//! ```text
//! store-conformance --command PROGRAM [ARGS...]   one process for each connection, as the engine starts it
//! store-conformance --socket PATH                 a store that runs as a service
//! ```
//!
//! Each case says `ok` or `FAILED` and why; one that needs what the store
//! says it lacks (a second tenant) or what the host does not give (root)
//! says `skipped`.  The exit status is 1 when a case failed or the store
//! could not be reached (a store of another version of `org.velarx.Storage`
//! is said to be one).  Run it against a scratch store: the cases put files
//! in it and forget the tenants they made.  A put hands the store a
//! directory of files that it links, so the cases make theirs in `TMPDIR`,
//! which has to be on the file system of the store.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use velarx_graph::conformance::tenants::{self, Store};
use velarx_graph::varlink::Remote;

/// How the store is reached.
enum Reach {
    Command(Vec<String>),
    Socket(PathBuf),
}

/// A new process of the store `command`, and the connection to it (its
/// descriptor 3).
fn spawned(command: &[String]) -> std::io::Result<(UnixStream, std::process::Child)> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| std::io::Error::other("an empty command"))?;
    let (ours, theirs) = UnixStream::pair()?;
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .env_clear()
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null());
    velarx_base::spawn::pass_fds(&mut cmd, theirs.as_raw_fd(), Vec::new());
    let child = cmd
        .spawn()
        .map_err(|e| std::io::Error::new(e.kind(), format!("start {program}: {e}")))?;
    Ok((ours, child))
}

/// The store, as the cases reach it.
fn store(reach: Reach) -> Store {
    match reach {
        Reach::Socket(path) => {
            let for_raw = path.clone();
            Store::reached_by(
                move |tenant, uid| {
                    let connect = || Remote::connect(&path, tenant).map(Arc::new);
                    match uid {
                        Some(uid) => tenants::as_user(uid, connect)?,
                        None => connect(),
                    }
                },
                move || UnixStream::connect(&for_raw),
                true,
            )
        }
        Reach::Command(command) => {
            let for_raw = command.clone();
            Store::reached_by(
                move |tenant, uid| {
                    if uid.is_some() {
                        return Err(std::io::Error::other(
                            "a command store has the user of its engine",
                        ));
                    }
                    let (ours, child) = spawned(&command)?;
                    Remote::on(ours, Some(child), tenant).map(Arc::new)
                },
                move || {
                    let (ours, mut child) = spawned(&for_raw)?;
                    // (it ends with the connection)
                    std::thread::spawn(move || child.wait());
                    Ok(ours)
                },
                false,
            )
        }
    }
}

macro_rules! list {
    ($store:expr; $($case:ident,)*) => {
        /// The cases, by name.
        const CASES: &[(&str, fn(&Store))] = &[$((stringify!($case), tenants::$case),)*];
    };
}
velarx_graph::tenant_conformance_suite_with!(list; ());

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let reach = match args.split_first() {
        Some((flag, rest)) if flag == "--command" && !rest.is_empty() => {
            Reach::Command(rest.to_vec())
        }
        Some((flag, rest)) if flag == "--socket" && rest.len() == 1 => {
            Reach::Socket(PathBuf::from(&rest[0]))
        }
        _ => {
            eprintln!("usage: store-conformance --command PROGRAM [ARGS...] | --socket PATH");
            return ExitCode::from(2);
        }
    };
    let store = store(reach);
    // (a store that cannot be reached, or speaks another version, is one
    // failure that says why, not one for each case)
    if let Err(e) = store.probe() {
        eprintln!("store-conformance: {e}");
        return ExitCode::FAILURE;
    }
    let mut failed = 0;
    for (name, case) in CASES {
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| case(&store)));
        match ran {
            Ok(()) => println!("ok {name}"),
            Err(why) => {
                failed += 1;
                let why = why
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or(why.downcast_ref::<&str>().copied())
                    .unwrap_or("a panic");
                println!("FAILED {name}: {why}");
            }
        }
    }
    if failed > 0 {
        println!("{failed} failed");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
