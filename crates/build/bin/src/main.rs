// SPDX-License-Identifier: Apache-2.0
//! `velarx-build`: builds of images from a Containerfile, apart from the
//! engine (`velarx build` runs it with its arguments).  The library
//! (crates/build) has the command line, the service and the modes the
//! build runs itself in.

fn main() -> std::process::ExitCode {
    let startup = velarx_sys::fd::Startup::take().expect("main is the first to take it");
    velarx_base::buildinfo::set(env!("VELARX_GIT_COMMIT"), env!("VELARX_BUILD_TIME"));
    velarx_build::entry::main(startup)
}
