// SPDX-License-Identifier: Apache-2.0
//! The man pages of `velarx-build`, written from its clap definition
//! (`make man` runs this; the pages are never in git): velarx-build.1,
//! velarx-build-build.1 (what `velarx build` and `velarx image build`
//! run) and velarx-build-service.1.
//!
//!     cargo run -p velarx-build --example generate-man-build -- [DIR]

use std::path::{Path, PathBuf};

fn main() -> std::io::Result<()> {
    let dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new("share/man").to_path_buf());
    std::fs::create_dir_all(&dir)?;
    let mut cmd = velarx_build::cli::command().disable_help_subcommand(true);
    cmd.build();
    write(&dir, &cmd)
}

/// The pages of `cmd`, one per subcommand too.
fn write(dir: &Path, cmd: &clap::Command) -> std::io::Result<()> {
    for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
        write(dir, sub)?;
    }
    clap_mangen::Man::new(cmd.clone()).generate_to(dir)?;
    Ok(())
}
