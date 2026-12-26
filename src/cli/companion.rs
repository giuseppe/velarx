// SPDX-License-Identifier: Apache-2.0
//! The commands that are programs of their own, which `velarx` runs:
//! `velarx kube ARGS` runs `velarx-kube ARGS` (Kubernetes YAML: `play`,
//! `down`, `generate`, `apply`), `velarx build ARGS` runs `velarx-build
//! build ARGS` (the builds of images); neither is part of the engine.  The
//! program is looked for next to this executable, then in `PATH`; the
//! global options `--config`, `--log-level` and `--log-format`, and the
//! engine the command names (`--socket` and the like, as
//! `--engine-socket`), come before ARGS.

use crate::cli::GlobalArgs;
use std::ffi::{OsStr, OsString};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

/// The program of `velarx kube`.
pub const KUBE: &str = "velarx-kube";
/// The program of `velarx build`.
pub const BUILD: &str = "velarx-build";

/// The program `program`, if it is installed.
fn find(program: &str, beside: Option<&Path>, path: Option<&OsStr>) -> Option<PathBuf> {
    let executable = |p: &PathBuf| {
        p.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    beside
        .map(|dir| dir.join(program))
        .into_iter()
        .chain(
            path.into_iter()
                .flat_map(std::env::split_paths)
                .map(|dir| dir.join(program)),
        )
        .find(executable)
}

/// The command line of the program: the global options, then `leading`
/// (the command of the program), then `args`.
fn command_line(global: &GlobalArgs, leading: &[&str], args: &[OsString]) -> Vec<OsString> {
    let mut line: Vec<OsString> = vec!["--config".into(), global.config.clone().into()];
    if let Some(level) = &global.log_level {
        line.extend(["--log-level".into(), level.into()]);
    }
    line.extend(["--log-format".into(), (&global.log_format).into()]);
    if let Some(socket) = &global.socket {
        line.extend(["--engine-socket".into(), socket.clone().into()]);
    }
    line.extend(leading.iter().map(OsString::from));
    line.extend(args.iter().cloned());
    line
}

/// Run `program` with `leading` and `args`: it replaces this process.
pub fn run(
    program: &str,
    global: &GlobalArgs,
    leading: &[&str],
    args: &[OsString],
) -> anyhow::Result<()> {
    let exe = std::env::current_exe().ok();
    let beside = exe.as_deref().and_then(Path::parent);
    let path = std::env::var_os("PATH");
    let Some(found) = find(program, beside, path.as_deref()) else {
        anyhow::bail!("{program} is not next to velarx nor in PATH");
    };
    let error = std::process::Command::new(&found)
        .args(command_line(global, leading, args))
        .exec();
    anyhow::bail!("cannot run {}: {error}", found.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(dir: &Path, name: &str, mode: u32) {
        let path = dir.join(name);
        // not executed
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn the_program_is_beside_the_executable_first_then_in_the_path() {
        let beside = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        program(other.path(), KUBE, 0o755);
        let path = std::env::join_paths([other.path()]).unwrap();
        assert_eq!(
            find(KUBE, Some(beside.path()), Some(&path)),
            Some(other.path().join(KUBE))
        );
        program(beside.path(), KUBE, 0o755);
        assert_eq!(
            find(KUBE, Some(beside.path()), Some(&path)),
            Some(beside.path().join(KUBE))
        );
        assert_eq!(find(KUBE, None, None), None);
    }

    #[test]
    fn a_file_that_cannot_run_is_not_a_program() {
        let dir = tempfile::tempdir().unwrap();
        program(dir.path(), KUBE, 0o644);
        let path = std::env::join_paths([dir.path()]).unwrap();
        assert_eq!(find(KUBE, None, Some(&path)), None);
    }

    #[test]
    fn the_global_options_come_before_the_arguments() {
        let cli = crate::cli::parse_for_test([
            "velarx",
            "--config",
            "/etc/c.toml",
            "--log-level",
            "debug",
            "kube",
            "--flag",
            "x",
        ])
        .unwrap();
        let crate::cli::Commands::Kube { args } = &cli.command else {
            panic!("not the kube command");
        };
        let line: Vec<_> = command_line(&cli.global, &[], args)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            line,
            [
                "--config",
                "/etc/c.toml",
                "--log-level",
                "debug",
                "--log-format",
                "text",
                "--flag",
                "x"
            ]
        );
    }

    #[test]
    fn the_engine_the_command_names_is_the_program_s() {
        let cli =
            crate::cli::parse_for_test(["velarx", "--socket", "/run/e.sock", "kube", "x"]).unwrap();
        let crate::cli::Commands::Kube { args } = &cli.command else {
            panic!("not the kube command");
        };
        let line: Vec<_> = command_line(&cli.global, &[], args)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            &line[line.len() - 3..],
            ["--engine-socket", "/run/e.sock", "x"]
        );
    }

    #[test]
    fn build_runs_the_build_command_of_its_program() {
        let cli =
            crate::cli::parse_for_test(["velarx", "image", "build", "-t", "x", "--layers=1", "."])
                .unwrap();
        let crate::cli::Commands::Image(crate::cli::ImageCommands::Build { args }) = &cli.command
        else {
            panic!("not the build command");
        };
        let line: Vec<_> = command_line(&cli.global, &["build"], args)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            &line[line.len() - 5..],
            ["build", "-t", "x", "--layers=1", "."]
        );
    }
}
