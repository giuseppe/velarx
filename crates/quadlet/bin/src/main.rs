// SPDX-License-Identifier: Apache-2.0
//! `velarx-quadlet list|print|rm|install`, and, as `velarx-system-generator`
//! or `velarx-user-generator` (links to it), the systemd generator that
//! makes the units of velarx's Quadlet files.

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;
use velarx_quadlet::{Entry, Kind};

#[derive(Parser)]
#[command(
    name = "velarx-quadlet",
    about = "The Quadlet files of velarx: /etc/velarx/systemd, or ~/.config/velarx/systemd for the user units",
    version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("VELARX_GIT_COMMIT"), ")")
)]
struct Cli {
    /// Work on the user units (the default unless root)
    #[arg(long, global = true)]
    user: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Table,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// List the files, their units and the states of these
    List {
        #[arg(long, value_enum, default_value = "table")]
        format: Format,
    },
    /// Show a file and its drop-ins
    Print {
        /// A file name of the directory, such as web.container
        name: String,
    },
    /// Remove files and their drop-ins
    Rm {
        /// Stop the units that are active
        #[arg(short, long)]
        force: bool,
        /// Do not run daemon-reload
        #[arg(long)]
        no_reload: bool,
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Copy files into the directory, if the generator accepts them
    Install {
        /// Replace the files that exist
        #[arg(long)]
        replace: bool,
        /// Do not run daemon-reload
        #[arg(long)]
        no_reload: bool,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
}

fn main() -> ExitCode {
    let mut args = std::env::args_os();
    let name = args.next().map(PathBuf::from).unwrap_or_default();
    let generator = match name.file_name().and_then(|n| n.to_str()) {
        Some("velarx-system-generator") => Some(Kind::System),
        Some("velarx-user-generator") => Some(Kind::User),
        _ => None,
    };
    let result = match generator {
        Some(kind) => velarx_quadlet::generate(kind, args),
        None => run(Cli::parse()),
    };
    if let Err(e) = result {
        eprintln!("Error: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run(cli: Cli) -> Result<()> {
    let kind = if cli.user || !rustix::process::getuid().is_root() {
        Kind::User
    } else {
        Kind::System
    };
    match cli.command {
        Command::List { format } => show(&velarx_quadlet::list(kind)?, format),
        Command::Print { name } => print!("{}", velarx_quadlet::print(kind, &name)?),
        Command::Rm {
            force,
            no_reload,
            names,
        } => velarx_quadlet::rm(kind, &names, force, !no_reload)?,
        Command::Install {
            replace,
            no_reload,
            paths,
        } => velarx_quadlet::install(kind, &paths, replace, !no_reload)?,
    }
    Ok(())
}

fn show(entries: &[Entry], format: Format) {
    match format {
        Format::Json => {
            let rows: Vec<_> = entries
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "name": e.name,
                        "unit": e.unit,
                        "state": e.state,
                        "hidden_by": e.hidden_by,
                    })
                })
                .collect();
            println!("{}", serde_json::Value::Array(rows));
        }
        Format::Table => {
            let dash = |s: &Option<String>| s.clone().unwrap_or_else(|| "-".into());
            let width = entries.iter().map(|e| e.name.len()).fold(4, usize::max);
            let unit = entries
                .iter()
                .map(|e| dash(&e.unit).len())
                .fold(4, usize::max);
            println!("{:width$}  {:unit$}  STATE", "NAME", "UNIT");
            for e in entries {
                println!(
                    "{:width$}  {:unit$}  {}",
                    e.name,
                    dash(&e.unit),
                    match &e.hidden_by {
                        Some(other) => format!("hidden by {other}"),
                        None => dash(&e.state),
                    }
                );
            }
        }
    }
}
