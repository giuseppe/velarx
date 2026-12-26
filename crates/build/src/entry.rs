// SPDX-License-Identifier: Apache-2.0
//! The entry of the binary `velarx-build`: the modes the build runs itself
//! in (its confined worker and git helper), the service, and the command
//! line.

/// Run `velarx-build` with the arguments of the process.
pub fn main(startup: velarx_sys::fd::Startup) -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next();
    let ran = match mode.as_deref().and_then(|a| a.to_str()) {
        // The confined copies of COPY and ADD.
        Some("build-worker") => {
            velarx_wire::proctitle::set("velarx-build-worker");
            crate::worker::main(&startup).map(|()| 0)
        }
        // The confined clones of ADD of a git repository.
        Some("git-clone") => {
            velarx_wire::proctitle::set("velarx-git");
            crate::git::main(&startup).map(|()| 0)
        }
        _ => crate::cli::main(startup),
    };
    match ran {
        Ok(code) => std::process::ExitCode::from(code),
        Err(e) => {
            eprintln!("Error: {e:#}");
            std::process::ExitCode::from(125)
        }
    }
}
