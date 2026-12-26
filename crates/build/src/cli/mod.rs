// SPDX-License-Identifier: Apache-2.0
//! The command line of `velarx-build`: `build` (what `velarx build` runs)
//! and `service` (`org.velarx.Builder` for the frontends).

mod args;
mod build;
mod local;

pub use args::{BuildArgs, BuildExtra, BuildUnsupported, RegistryAccessArgs};

use crate::builder::{Builder, BuilderService};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use velarx_proto::connect::Dial;

/// `velarx-build`.
#[derive(clap::Parser, Debug)]
#[command(name = "velarx-build", about = "Build images for velarx")]
struct Cli {
    /// The configuration file (default: velarx's)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// The level of the log: error, warn, info, debug or trace
    #[arg(long, global = true)]
    log_level: Option<String>,
    /// The format of the log: text or json
    #[arg(long, global = true, default_value = "text")]
    log_format: String,
    /// The socket of the engine (default: that of the configuration); an
    /// engine named here is never started
    #[arg(long, global = true, value_name = "PATH")]
    engine_socket: Option<PathBuf>,
    /// The engine is not started when nothing serves its socket
    #[arg(long, global = true)]
    no_start_engine: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Build an image from a Dockerfile/Containerfile
    Build(Box<BuildArgs>),
    /// Serve the builds of the frontends (`org.velarx.Builder`) on
    /// `build.sock` of the services directory
    Service {
        /// The listening socket is this descriptor (a frontend started the
        /// service), else systemd's, else it is bound here
        #[arg(long)]
        listen_fd: Option<i32>,
        /// The service ends when the other end of this socket closes (the
        /// frontend that started it went)
        #[arg(long)]
        lifeline_fd: Option<i32>,
    },
    /// Print the version
    Version,
}

/// The clap definition of the command line (the man pages are written
/// from it), with podman's (pflag) rule for an option's value: a negative
/// number after the option is its value (`--retry -1`), which clap would
/// take for a short option.
pub fn command() -> clap::Command {
    fn negative(cmd: clap::Command) -> clap::Command {
        cmd.mut_args(|a| {
            if a.get_action().takes_values() && !a.is_positional() {
                a.allow_negative_numbers(true)
            } else {
                a
            }
        })
        .mut_subcommands(negative)
    }
    negative(<Cli as clap::CommandFactory>::command())
}

/// podman's (pflag's) words for a value of an option that does not parse
/// (`invalid argument "-1" for "--retry" flag: strconv.ParseUint: parsing
/// "-1": invalid syntax`); none for the other errors, which keep clap's.
fn go_value_error(e: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let arg = e.get(ContextKind::InvalidArg)?.to_string();
    let value = e.get(ContextKind::InvalidValue)?.to_string();
    let flag = arg.split_whitespace().next()?;
    let boolean = matches!(
        e.get(ContextKind::ValidValue),
        Some(ContextValue::Strings(v)) if v == &["true", "false"]
    );
    let go = match e.kind() {
        ErrorKind::InvalidValue if boolean => {
            format!("strconv.ParseBool: parsing {value:?}: invalid syntax")
        }
        ErrorKind::ValueValidation => {
            let cause = std::error::Error::source(e)
                .map(|s| s.to_string())
                .unwrap_or_default();
            match cause.as_str() {
                "invalid digit found in string" | "cannot parse integer from empty string" => {
                    format!("strconv.ParseInt: parsing {value:?}: invalid syntax")
                }
                "invalid float literal" => {
                    format!("strconv.ParseFloat: parsing {value:?}: invalid syntax")
                }
                // (a negative number for an unsigned option: pflag's uint)
                _ if cause.contains(" is not in ") && value.starts_with('-') => {
                    format!("strconv.ParseUint: parsing {value:?}: invalid syntax")
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(format!(
        "invalid argument {value:?} for {flag:?} flag: {go}"
    ))
}

/// The command line `args` (the program's name first), as clap reads it:
/// Go's booleans glued to a flag (`--layers=1`) become clap's.
fn parse(mut args: Vec<OsString>) -> Result<Cli, clap::Error> {
    use clap::error::{ContextKind, ErrorKind};
    use clap::FromArgMatches;
    loop {
        match command()
            .try_get_matches_from(&args)
            .and_then(|m| Cli::from_arg_matches(&m))
        {
            Ok(cli) => return Ok(cli),
            Err(e) => {
                let invalid = e.get(ContextKind::InvalidArg).map(|a| a.to_string());
                let changed = match (e.kind(), invalid) {
                    (ErrorKind::TooManyValues | ErrorKind::UnknownArgument, Some(flag)) => {
                        velarx_wire::flags::plain_bool_flag(&mut args, &flag)
                    }
                    (ErrorKind::InvalidValue | ErrorKind::ValueValidation, Some(flag)) => {
                        velarx_wire::flags::go_bool_value(&mut args, &flag)
                    }
                    _ => false,
                };
                if !changed {
                    return Err(e);
                }
            }
        }
    }
}

/// Run the command line of the process: the status it exits with.
pub fn main(startup: velarx_sys::fd::Startup) -> anyhow::Result<u8> {
    let cli = match parse(std::env::args_os().collect()) {
        Ok(cli) => cli,
        Err(e) => {
            match go_value_error(&e) {
                Some(words) => eprintln!("Error: {words}"),
                None => {
                    let _ = e.print();
                }
            }
            return Ok(if e.use_stderr() { 125 } else { 0 });
        }
    };
    velarx_wire::logging::init(cli.log_level.as_deref().unwrap_or("warn"), &cli.log_format);
    let config_path = match &cli.config {
        Some(p) => p.clone(),
        None => velarx_config::DefaultDirs::current()?.config_file,
    };
    let mut config = velarx_config::Config::load_or_default(&config_path)?;
    let no_start_engine = cli.no_start_engine || cli.engine_socket.is_some();
    if let Some(socket) = cli.engine_socket {
        config.engine.socket = Some(socket);
    }
    let config = Arc::new(config);
    match cli.command {
        Command::Version => {
            println!(
                "velarx-build version {} ({})",
                env!("CARGO_PKG_VERSION"),
                velarx_base::buildinfo::commit()
            );
            Ok(0)
        }
        Command::Build(args) => {
            let socket = config.engine_socket();
            let _kept = keep_engine(no_start_engine, &config_path, &socket)?;
            join_store_namespaces(&socket)?;
            let local = local::Local::new(config, Dial::Path(socket))?;
            match (build::run(*args, &local), local.signalled()) {
                (Ok(()), _) => Ok(0),
                // (a build stopped by ^C or SIGTERM ends with the status of
                // that signal, as podman's)
                (Err(_), Some(signal)) => Ok(128 + signal as u8),
                (Err(e), None) => Err(e),
            }
        }
        Command::Service {
            listen_fd,
            lifeline_fd,
        } => {
            serve(
                no_start_engine,
                &config_path,
                config,
                &startup,
                listen_fd,
                lifeline_fd,
            )?;
            Ok(0)
        }
    }
}

/// Join the user and mount namespaces of the rootless user of the store of
/// the engine of `socket` (`GetNamespaces`), as the engine and the commands
/// are in them, so that the files a build writes for the store are as the
/// engine's are.  Before any thread: a process with more than one cannot
/// join a user namespace.  Nothing to join for root.
fn join_store_namespaces(socket: &Path) -> anyhow::Result<()> {
    use std::os::fd::AsFd;
    use velarx_proto::engine::EngineProxy;
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    // (a runtime of this thread alone, ended before the joins: its
    // blocking threads, if any, are joined as it is dropped)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (answer, fds) = rt.block_on(async {
        let mut conn = velarx_proto::connect::connect_checked_via(&Dial::Path(socket.into()))
            .await
            .map_err(|e| anyhow::anyhow!("the engine: {e:?}"))?;
        conn.get_namespaces()
            .await
            .map_err(|e| anyhow::anyhow!("the engine: {e}"))
    })?;
    drop(rt);
    let answer = answer.map_err(|e| anyhow::anyhow!("the namespaces of the store: {e}"))?;
    let mut fds: Vec<Option<std::os::fd::OwnedFd>> = fds.into_iter().map(Some).collect();
    let mut take = |kind: &str| {
        answer
            .namespaces
            .get(kind)
            .and_then(|i| fds.get_mut(usize::try_from(*i).ok()?)?.take())
    };
    let (user, mnt) = match (take("user"), take("mnt")) {
        (Some(user), Some(mnt)) => (user, mnt),
        (None, None) => return Ok(()),
        _ => anyhow::bail!("the namespaces of the store: the engine gave one of two"),
    };
    // (a join of a mount namespace moves to its root: the paths of the
    // command are of the directory it was in, which it sees)
    let cwd = rustix::fs::open(
        ".",
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    velarx_nsid::join_user_and_mount(user.as_fd(), mnt.as_fd())
        .map_err(|e| anyhow::anyhow!("the namespaces of the store: {e}"))?;
    rustix::process::fchdir(&cwd)?;
    // (a process that joined a user namespace is not dumpable: its
    // /proc/self would be the owner's no more)
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::Dumpable)?;
    Ok(())
}

/// Make sure the engine serves its socket for as long as this process
/// needs it: `velarx` next to this binary starts it when nothing does.
fn keep_engine(
    no_start: bool,
    config_path: &Path,
    socket: &Path,
) -> anyhow::Result<Option<velarx_proto::connect::Kept>> {
    if no_start {
        return Ok(None);
    }
    let Some(exe) = std::env::current_exe()?
        .parent()
        .map(|d| d.join("velarx"))
        .filter(|p| p.is_file())
    else {
        anyhow::bail!(
            "no `velarx` next to velarx-build to start the engine with \
             (--no-start-engine if something else does)"
        );
    };
    let command = || {
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("--config").arg(config_path);
        cmd.args(["varlink", "--listen-fd", "3", "--time", "0"]);
        cmd
    };
    velarx_proto::connect::keep_engine(socket, command)
        .map(Some)
        .map_err(|e| anyhow::anyhow!(e))
}

/// `velarx-build service`: serve until idle for `[build]
/// service_idle_secs`, the lifeline closed, or a signal to stop; the
/// builds that run then stop as builds asked to stop do.
fn serve(
    no_start_engine: bool,
    config_path: &Path,
    config: Arc<velarx_config::Config>,
    startup: &velarx_sys::fd::Startup,
    listen_fd: Option<i32>,
    lifeline_fd: Option<i32>,
) -> anyhow::Result<()> {
    use velarx_activation as activation;
    let inherited = activation::Inherited::take(startup, listen_fd)?;
    let lifeline = lifeline_fd
        .map(|fd| -> anyhow::Result<std::os::fd::OwnedFd> {
            // (a number that is no descriptor is refused, not taken)
            let owned = startup
                .adopt(fd)
                .ok_or_else(|| anyhow::anyhow!("descriptor {fd} is not open"))?;
            rustix::io::fcntl_setfd(&owned, rustix::io::FdFlags::CLOEXEC)?;
            Ok(owned)
        })
        .transpose()
        .map_err(|e| anyhow::anyhow!("--lifeline-fd: {e}"))?;
    let socket = config.build_socket();
    let (listener, ours) = activation::listener_for(&socket, inherited)
        .map_err(|e| anyhow::anyhow!("the builder: {e}"))?;
    let engine_socket = config.engine_socket();
    let _kept = keep_engine(no_start_engine, config_path, &engine_socket)?;
    join_store_namespaces(&engine_socket)?;
    velarx_wire::proctitle::set("velarx-builder");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    // (the connections are served in local tasks of this thread, as zlink's
    // servers are; the builds they start run on the threads of the runtime)
    let local = tokio::task::LocalSet::new();
    rt.block_on(local.run_until(async move {
        listener.set_nonblocking(true)?;
        let listener = tokio::net::UnixListener::from_std(listener)?;
        let builder = Builder::new(config.clone(), Dial::Path(engine_socket))?;
        // (one a frontend started lives as long as that frontend: the
        // socket is the frontend's, no one would start it again)
        let idle = (lifeline.is_none() && config.build.service_idle_secs > 0).then(|| activation::IdleExit {
            after: std::time::Duration::from_secs(config.build.service_idle_secs),
            socket: ours.then(|| socket.clone()),
            last: false,
            lock: None,
        });
        let activity = activation::Activity::new(activation::Limits::of(&config.services));
        builder.serving(activity.clone());
        let serving = activation::serve_varlink_on(
            listener,
            idle,
            velarx_proto::trusted_uid,
            activity,
            "builder",
            BuilderService(builder.clone()),
        );
        let lifeline = async {
            match lifeline {
                Some(owned) => {
                    use tokio::io::AsyncReadExt;
                    let stream = std::os::unix::net::UnixStream::from(owned);
                    stream.set_nonblocking(true)?;
                    let mut stream = tokio::net::UnixStream::from_std(stream)?;
                    let mut byte = [0u8; 1];
                    // (nothing is ever sent: a read returns when it is closed)
                    while stream.read(&mut byte).await.is_ok_and(|n| n > 0) {}
                    std::io::Result::Ok(())
                }
                None => std::future::pending().await,
            }
        };
        let mut signals = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            () = serving => {}
            ended = lifeline => ended?,
            _ = signals.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        let limit = std::time::Duration::from_secs(config.server.shutdown_timeout_secs);
        let left = builder.stop(limit).await;
        if left > 0 {
            tracing::warn!(
                "{left} builds did not stop in {}s: `system prune --build` removes their containers",
                limit.as_secs()
            );
        }
        if ours {
            activation::remove_own_socket(&socket, None);
        }
        anyhow::Ok(())
    }))
}

/// The absolute path of an output file of the command.
pub(crate) fn absolute_path(path: String) -> anyhow::Result<String> {
    std::path::absolute(&path)
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(|e| anyhow::anyhow!("{path}: {e}"))
}

fn write_file(path: &Path, content: &str) -> anyhow::Result<()> {
    std::fs::write(path, content).map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))
}

/// `--digest` of a command that makes images: `sha256` or `sha512`, any
/// other word refused by name (the engine checks it too).
fn check_digest_flag(digest: Option<&str>) -> anyhow::Result<()> {
    match digest {
        Some(d) => velarx_types::digest::Algorithm::for_creation(d)
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("--digest: {e}")),
        None => Ok(()),
    }
}

/// A size in podman's syntax; `-1` is "no limit".
fn parse_memory_size(s: &str) -> anyhow::Result<i64> {
    if s.trim() == "-1" {
        return Ok(-1);
    }
    velarx_proto::size::ram_in_bytes(s.trim()).map_err(|e| anyhow::anyhow!("{e}"))
}

/// The mode of the option `flag`, the default for none.
fn opt_mode<T: Default + std::str::FromStr<Err = velarx_wire::request::ModeError>>(
    flag: &str,
    text: Option<String>,
) -> anyhow::Result<T> {
    text.map_or(Ok(T::default()), |t| {
        t.parse().map_err(|e| anyhow::anyhow!("{flag}: {e}"))
    })
}

/// How a failed pull is tried again (`--retry`, `--retry-delay`).
fn retry_of(count: Option<u32>, delay: Option<&str>) -> Result<velarx_proto::retry::Retry, String> {
    Ok(velarx_proto::retry::Retry {
        count,
        delay_ms: delay
            .map(parse_duration)
            .transpose()?
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
    })
}

/// A duration as podman takes it (Go's: `500ms`, `10s`, `1m30s`), or
/// seconds.
fn parse_duration(s: &str) -> Result<std::time::Duration, String> {
    velarx_proto::duration::parse_duration_or_seconds(s)
        .ok_or_else(|| format!("invalid duration `{}`", s.trim()))
}

/// What a build sends: `--creds` and the certificates as they are; the
/// auth file stays here, and the build asks for the entries of the
/// endpoints of each reference it pulls.
fn build_access(
    args: &RegistryAccessArgs,
) -> anyhow::Result<(
    velarx_registry::auth::RegistryAccess,
    Option<velarx_registry::AuthConfig>,
)> {
    let mut access = velarx_registry::auth::RegistryAccess::default();
    if let Some(c) = &args.creds {
        access.creds =
            Some(velarx_registry::Credentials::parse_creds(c).map_err(|e| anyhow::anyhow!(e))?);
    }
    if let Some(dir) = &args.cert_dir {
        access.certs = Some(
            velarx_registry::certs::RawCerts::read_dir(dir)
                .map_err(|e| anyhow::anyhow!("--cert-dir `{}`: {e}", dir.display()))?,
        );
    }
    let Some(path) = &args.authfile else {
        return Ok((access, None));
    };
    if let Err(e) = std::fs::metadata(path) {
        let why = match e.kind() {
            std::io::ErrorKind::NotFound => "no such file or directory".to_string(),
            _ => e.to_string(),
        };
        anyhow::bail!(
            "credential file is not accessible: faccessat {}: {why}",
            path.display()
        );
    }
    let file = velarx_registry::AuthConfig::load_file(path);
    // (a file that cannot be read is an error now, not at the first pull)
    file.export_for(&[]).map_err(|e| anyhow::anyhow!(e))?;
    Ok((access, Some(file)))
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    #[test]
    fn a_glued_go_boolean_is_taken() {
        let cli = parse(
            [
                "velarx-build",
                "build",
                "--layers=1",
                "--rm=T",
                "-t",
                "x",
                ".",
            ]
            .iter()
            .map(Into::into)
            .collect(),
        )
        .unwrap();
        let Command::Build(args) = cli.command else {
            panic!("not build");
        };
        assert!(args.layers && args.rm);
        assert_eq!(args.tag, ["x"]);
    }

    /// A negative number is the value of the option before it, refused
    /// with pflag's words when the option is unsigned.
    #[test]
    fn a_negative_number_is_a_value_with_pflag_words() {
        let line = |a: &[&str]| a.iter().map(Into::into).collect::<Vec<OsString>>();
        let e = parse(line(&["velarx-build", "build", "--retry", "-1", "."]))
            .err()
            .unwrap();
        assert_eq!(
            go_value_error(&e).as_deref(),
            Some(
                r#"invalid argument "-1" for "--retry" flag: strconv.ParseUint: parsing "-1": invalid syntax"#
            )
        );
        let cli = parse(line(&["velarx-build", "build", "--retry", "2", "."])).unwrap();
        let Command::Build(args) = cli.command else {
            panic!("not build");
        };
        assert_eq!(args.extra.retry, Some(2));
    }
}
