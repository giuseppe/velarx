// SPDX-License-Identifier: Apache-2.0
//! The entry of the monitor process: the command line, the launch of a
//! monitor of a container (a process of its own, or a thread of the
//! engine), the namespaces it enters and the setup that `run` does
//! before the poll loop starts.

use super::*;

/// The entry point of `velarx-monitor --varlink-fd N RUNDIR`, and of
/// `velarx-monitor --image-server NAME` for a `NAME` among `servers`.
pub fn main(startup: &velarx_sys::fd::Startup, servers: &[ImageServer]) -> i32 {
    monitor_main(std::env::args_os().skip(1), startup, servers)
}

/// An image server a storage driver provides: the process that serves the
/// layers of an image for the driver as `velarx-monitor --image-server
/// name`.  The binary of the monitor lists the ones it links; the monitor
/// knows no driver.
pub struct ImageServer {
    /// The driver's name, the argument after `--image-server`.
    pub name: &'static str,
    /// The process that serves, which returns its exit status.
    pub main: fn(&velarx_sys::fd::Startup) -> i32,
}

/// What the command line of `velarx-monitor` asks for.
pub(super) enum Invocation<'a> {
    /// `--image-server NAME`: the layers of an image for the driver.
    ImageServer(&'a ImageServer),
    /// `--varlink-fd N RUNDIR`: the monitor of the container of `RUNDIR`,
    /// whose first connection is the descriptor `N`.
    Monitor { varlink_fd: i32, dir: PathBuf },
}

/// The argument that makes the binary an image server.
pub const IMAGE_SERVER_FLAG: &str = "--image-server";

const USAGE: &str =
    "usage: velarx-monitor --varlink-fd N RUNDIR | velarx-monitor --image-server NAME";

fn parse_command<'a>(
    args: impl IntoIterator<Item = std::ffi::OsString>,
    servers: &'a [ImageServer],
) -> Result<Invocation<'a>, String> {
    let args: Vec<_> = args.into_iter().collect();
    match args.as_slice() {
        [flag, name] if flag == IMAGE_SERVER_FLAG => servers
            .iter()
            .find(|s| name == s.name)
            .map(Invocation::ImageServer)
            .ok_or_else(|| format!("velarx-monitor: no image server {name:?}")),
        [flag, n, dir] if flag == "--varlink-fd" => {
            let varlink_fd = n
                .to_str()
                .and_then(|n| n.parse::<i32>().ok())
                .filter(|n| *n >= 3)
                .ok_or_else(|| format!("--varlink-fd takes a descriptor number, not {n:?}"))?;
            Ok(Invocation::Monitor {
                varlink_fd,
                dir: PathBuf::from(dir),
            })
        }
        _ => Err(USAGE.to_string()),
    }
}

/// The monitor with the arguments after its name: the binary of its own
/// calls this with its arguments, a subcommand of another binary with
/// what follows `monitor`.  Everything the monitor needs is in the run
/// directory and the descriptors it was passed; nothing assumes who started
/// it.
pub fn monitor_main(
    args: impl IntoIterator<Item = std::ffi::OsString>,
    startup: &velarx_sys::fd::Startup,
    servers: &[ImageServer],
) -> i32 {
    let (varlink_fd, dir) = match parse_command(args, servers) {
        Ok(Invocation::Monitor { varlink_fd, dir }) => (varlink_fd, dir),
        // (the same binary serves the layers of an image for the driver)
        Ok(Invocation::ImageServer(server)) => return (server.main)(startup),
        Err(why) => {
            eprintln!("{why}");
            return 2;
        }
    };
    if let Err(e) = velarx_base::cgroup::require_v2() {
        diag(&format!("monitor failed: {e}"));
        return 1;
    }
    match run(
        &dir,
        Launch::Process {
            startup,
            varlink_fd,
        },
    ) {
        Ok(code) => code,
        Err(e) => {
            diag(&format!("monitor failed: {e}"));
            1
        }
    }
}

/// Where the panic message of the monitor goes, and what happens to the
/// container: without its monitor it cannot be stopped or reaped.
fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        diag(&format!("panic: {info}"));
        velarx_sys::pidfd::kill_raw(CONTAINER_PIDFD.load(Ordering::Relaxed));
        default(info);
    }));
}

/// How the monitor runs.
pub enum Launch<'a> {
    /// A process of its own (`velarx-monitor --varlink-fd N RUNDIR`): the
    /// first connection is its descriptor `varlink_fd`, the others are
    /// named by `MonitorConfig::fds`.  The token is the claim that they are
    /// the numbers the starter passed.
    Process {
        startup: &'a velarx_sys::fd::Startup,
        varlink_fd: i32,
    },
    /// In the process that runs the container in the foreground (`run
    /// --no-monitor`), which keeps its session and its terminal, and whose
    /// client part (with copies of the standard streams, which go to the
    /// log of the monitor as for a process of its own) forwards the signals
    /// it gets to the container.
    InProcess {
        boot: OwnedFd,
        preserved: Vec<OwnedFd>,
        /// The signals that stop the container (as for a monitor of its
        /// own), besides SIGCHLD; the others are the client's.
        stop_signals: Vec<i32>,
        /// The `NOTIFY_SOCKET` of the engine's service manager, if the
        /// container may talk to it.
        notify_socket: Option<String>,
        /// Variables the commands of the monitor get in addition.
        env: Vec<(String, String)>,
        /// The mounts of the root file system (`MonitorConfig::rootfs_fds`)
        rootfs_fds: Vec<OwnedFd>,
        /// The network namespace of the container, if the engine made it
        /// (`MonitorConfig::netns_fd`).
        netns: Option<OwnedFd>,
        /// The directory of the health log (`InheritedFds::health_log_dir`).
        health_log_dir: Option<OwnedFd>,
        /// The rootless namespace of the bridge networks
        /// (`InheritedFds::bridge_netns`).
        bridge_netns: Option<OwnedFd>,
    },
}

pub fn run_in_process(dir_path: &Path, launch: Launch<'_>) -> io::Result<i32> {
    run(dir_path, launch)
}

/// Move to the transient scope the engine named (`spawn::SCOPE_ENV`), so
/// that the monitor of a container does not go with the scope of the
/// command that started it (a terminal, a tmux server, a CI job).  A
/// manager that does not make it leaves the monitor where it is: it only
/// loses that protection.  A monitor that cannot tell whose manager to ask
/// (its uid map is unreadable) does not go on: it is an error of the host.
fn enter_scope() -> io::Result<()> {
    let Some(unit) = std::env::var_os(velarx_base::spawn::SCOPE_ENV) else {
        return Ok(());
    };
    // (not for what the monitor starts: `child_command`)
    let Some(unit) = unit.to_str() else {
        return Ok(());
    };
    let system = velarx_wire::sdbus::system_manager().map_err(io::Error::other)?;
    let pid = std::process::id();
    if let Err(e) =
        velarx_wire::sdbus::start_scope(system, unit, "velarx monitor", &[pid], false, None, true)
    {
        diag(&format!("no scope {unit}: {e}"));
    }
    velarx_base::trace::point("scope requested");
    Ok(())
}

fn run(dir_path: &Path, launch: Launch<'_>) -> io::Result<i32> {
    velarx_base::trace::point("monitor start");
    enter_scope()?;
    rustix::process::umask(Mode::from_raw_mode(0o077));
    let mut cfg = MonitorConfig::read(dir_path)?;
    let in_process = matches!(launch, Launch::InProcess { .. });
    // The mount namespace the monitor started in, where the mounts of the
    // engine are: the jobs that unmount (the removal of an `--rm` container)
    // work in it.
    let mut settler = Settler::new(cfg.settle.clone())?;
    // The service manager of the process that started us is ours alone:
    // what the monitor starts does not see it (`child_command`).
    let notify_target = match &launch {
        Launch::Process { .. } => std::env::var("NOTIFY_SOCKET").ok(),
        Launch::InProcess { notify_socket, .. } => notify_socket.clone(),
    }
    .filter(|t| notify::valid_target(t));
    let netns: Option<Arc<OwnedFd>>;
    let health_log_dir: Option<OwnedFd>;
    let bridge_netns: Option<OwnedFd>;
    let (boot, preserved, signal_set) = match launch {
        Launch::Process {
            startup,
            varlink_fd,
        } => {
            velarx_wire::proctitle::set_cmdline(
                format!(
                    "velarx-monitor: {} {} {}",
                    short_id(&cfg.id),
                    cfg.log.name,
                    cfg.log.image
                )
                .trim_end(),
            );
            if cfg.leave_parent {
                leave_parent()?;
            }
            netns = netns_fd(startup, &cfg)?;
            health_log_dir = health_log_dir_fd(startup, &cfg)?;
            bridge_netns = bridge_netns_fd(startup, &cfg)?;
            settler.set_netns(netns.clone());
            if cfg.private_mounts {
                // before any mount and any thread
                settler.set_outer_mnt(Some(velarx_nsid::open_of(
                    "thread-self",
                    velarx_nsid::Kind::Mnt,
                )?));
                super::super::image::private_mount_namespace()?;
            }
            // A session of its own: the monitor outlives the daemon and its
            // terminal.
            let _ = rustix::process::setsid();
            // The daemon's end of the first connection is a descriptor
            // handed down.
            let boot = boot_fd(startup, varlink_fd)?;
            let preserved = preserved_fds(startup, &cfg.fds.preserved);
            super::super::image::keep_mount_fds(rootfs_fds(startup, &cfg.fds.rootfs));
            if cfg.log.driver != LogDriver::Passthrough {
                redirect_stdio(dir_path)?;
            }
            let signals = vec![
                libc::SIGCHLD,
                libc::SIGTERM,
                libc::SIGINT,
                libc::SIGHUP,
                libc::SIGUSR1,
            ];
            (boot, preserved, signals)
        }
        Launch::InProcess {
            boot,
            preserved,
            stop_signals,
            notify_socket: _,
            env,
            rootfs_fds,
            netns: handed_netns,
            health_log_dir: handed_log_dir,
            bridge_netns: handed_bridge,
        } => {
            health_log_dir = handed_log_dir;
            bridge_netns = handed_bridge;
            let _ = CHILD_ENV.set(env);
            super::super::image::keep_mount_fds(rootfs_fds.into_iter().map(Some).collect());
            netns = handed_netns.map(Arc::new);
            settler.set_netns(netns.clone());
            // The process is already where it belongs (the main process of
            // a unit, a child of a shell).
            cfg.leave_parent = false;
            if cfg.private_mounts {
                // before any mount; unshare(CLONE_NEWNS) moves this thread
                // only, the monitor's, which forks the runtime and serves
                // FUSE (the attach thread only moves stream data)
                settler.set_outer_mnt(Some(velarx_nsid::open_of(
                    "thread-self",
                    velarx_nsid::Kind::Mnt,
                )?));
                super::super::image::private_mount_namespace()?;
            }
            // What the monitor says goes to its log as for a process of its
            // own; the client part has its own copies of the streams.
            if cfg.log.driver != LogDriver::Passthrough {
                redirect_stdio(dir_path)?;
            }
            let mut signals = vec![libc::SIGCHLD];
            signals.extend(stop_signals);
            (boot, preserved, signals)
        }
    };
    install_panic_hook();
    if cfg.image.is_some() {
        // What the file system and the fetches say goes to `monitor.log`
        // (with passthrough standard error is the caller's, which the
        // container writes to: nothing of the monitor's goes there).
        // (debug when the engine's is, for an enforced image: the links
        // of its chain of trust, `image::mount`; a few lines a start)
        let level = match cfg.image.as_ref().is_some_and(|i| i.debug && i.enforce) {
            true => tracing::Level::DEBUG,
            false => tracing::Level::INFO,
        };
        let logger = tracing_subscriber::fmt()
            .with_max_level(level)
            .with_ansi(false);
        let _ = if cfg.log.driver == LogDriver::Passthrough {
            open_monitor_log(dir_path)
                .map_err(|e| diag(&format!("cannot open the log of the monitor: {e}")))
                .ok()
                .map(|log| logger.with_writer(std::sync::Mutex::new(log)).try_init())
        } else {
            Some(logger.with_writer(std::io::stderr).try_init())
        };
    }

    let signals = sys::SignalGuard::new(&signal_set)?;
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;

    let dir = rustix::fs::open(
        dir_path,
        OFlags::DIRECTORY | OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    // (before the socket: from here on the monitor is known to live)
    let identity = super::super::hold_identity(dir.as_fd())?;
    let _ = rustix::fs::unlinkat(&dir, proto::EXIT_FILE, rustix::fs::AtFlags::empty());
    let _ = rustix::fs::unlinkat(&dir, proto::SOCKET, rustix::fs::AtFlags::empty());
    let listener = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    net::bind(
        &listener,
        &SocketAddrUnix::new(proto::socket_path(&dir, proto::SOCKET))?,
    )?;
    net::listen(&listener, 16)?;

    let logger = open_logger(&cfg)?;
    let cfg_stall_ms = cfg.client_stall_ms;
    let restarts = super::super::restart::Restarts::after(cfg.restart.count);

    // (`--rm` removes its anonymous volumes)
    let plan = proto::ExitPlan {
        remove: cfg.auto_remove,
        volumes: true,
    };
    let mut m = Monitor {
        cfg,
        dir,
        dir_path: dir_path.to_path_buf(),
        signals,
        listener,
        clients: Vec::new(),
        next_id: 1,
        state: RunState::Created,
        init: None,
        started_ns: None,
        started_at: None,
        exit: None,
        pending_start: None,
        stop_requested: false,
        out_r: None,
        err_r: None,
        pty: None,
        stdin_w: None,
        stdin_buf: VecDeque::new(),
        stdin_close: false,
        logger,
        exited: None,
        done: false,
        public_root: None,
        held_ports: Vec::new(),
        preserved,
        rootfs: None,
        settler,
        runtime_deleted: false,
        asked_to_stop: false,
        stall_limit: Duration::from_millis(cfg_stall_ms),
        execs: Vec::new(),
        exec_seq: 0,
        oom_watch: None,
        oom: false,
        notify_sock: None,
        notifier: None,
        ready_sent: false,
        notify_target,
        extend_next: None,
        tracker: None,
        health_next: None,
        health_run: None,
        health_log_dir,
        bridge_netns,
        health_waiters: Vec::new(),
        stop_waiters: Vec::new(),
        wait_waiters: Vec::new(),
        remove_waiters: Vec::new(),
        removing_created: false,
        settled_told: None,
        killed: false,
        paused: false,
        plan,
        health_restart: false,
        stop_kill_at: None,
        _identity: identity,
        run_deadline: None,
        timed_out: false,
        reap_pending: false,
        restarts,
        restart: None,
        restarted: false,
        pinned: Default::default(),
        netns,
        restart_spec: None,
        run_process: None,
        restore: None,
        checkpointed: false,
        in_process,
        created: Created::Waiting,
        restored: false,
    };
    // The first call of the boot connection, which the engine wrote before
    // it started us, is `Create`: the container is made when it is answered.
    rustix::fs::fcntl_setfl(&boot, OFlags::NONBLOCK)?;
    let boot = m.add_client(boot);
    m.serve_create(boot)?;
    if m.created == Created::Failed {
        m.flush_all(Duration::from_secs(2));
        m.release_mounts();
        m.cleanup_files();
        return Ok(1);
    }
    if m.restored {
        m.mark_started();
    }
    m.join_bridge_netns();
    m.event_loop();
    // Before the socket goes: a client that sees the monitor gone may start
    // the container again on the same mount points.
    m.release_mounts();
    m.cleanup_files();
    m.leave_cgroups();
    // The root file system is released first: the monitor removes
    // what is under it.
    m.rootfs = None;
    m.settler.finish();
    // The clients have the rest of the output, as long as they read it: one
    // that is only slow is no stalled one (the container is gone already).
    let limit = m.stall_limit.max(Duration::from_secs(2));
    m.flush_all(limit);
    // (the jobs write the store back after they reported: the clients that
    // wait for the end of the container are told already)
    m.settler.wait_ended();
    // The status of the container, so that a service manager that runs the
    // monitor sees how the container ended (`Restart=on-failure`).  For the
    // main process of a unit, a stop that was asked for (`systemctl stop`,
    // `velarx stop`) is a clean end, whatever the stop signal made of the
    // status.
    // (a published --conmon-pidfile is a unit's PIDFile=)
    let unit = m.cfg.leave_parent || m.notify_target.is_some() || m.cfg.monitor_pid_file.is_some();
    Ok(match &m.exit {
        Some(_) if m.asked_to_stop && unit => 0,
        Some(e) => e.code & 0xff,
        None => 0,
    })
}

/// Go on in a child of this process, which exits: the monitor is then a
/// child of the service manager (the subreaper of the unit), not of the
/// command that started it.  systemd waits for the exit of a main process
/// (`MAINPID=`) only if it is its own child; it kills one that is not at
/// once when the unit stops, and the container gets no stop signal.
fn leave_parent() -> io::Result<()> {
    match velarx_sys::process::fork_single_threaded("the monitor")? {
        velarx_sys::process::Fork::Child(_) => Ok(()),
        // leave without running destructors or flushing: the child owns
        // everything
        velarx_sys::process::Fork::Parent(_) => velarx_sys::process::exit_now(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_names_the_connection() {
        let args = |a: &[&str]| a.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        let servers = [ImageServer {
            name: "some",
            main: |_| 7,
        }];
        let parse = |a: &[&str]| parse_command(args(a), &servers);
        assert!(matches!(
            parse(&["--varlink-fd", "3", "/run/x"]),
            Ok(Invocation::Monitor { varlink_fd: 3, dir }) if dir == Path::new("/run/x")
        ));
        assert!(matches!(
            parse(&["--image-server", "some"]),
            Ok(Invocation::ImageServer(s)) if s.name == "some"
        ));
        // (a server is asked for by name: none, or one that is not listed, is no server)
        assert!(parse(&["--image-server"]).is_err());
        assert!(parse(&["--image-server", "other"])
            .err()
            .is_some_and(|e| e.contains("\"other\"")));
        // (no implicit descriptor, and none of the standard ones)
        assert!(parse(&["/run/x"]).is_err());
        assert!(parse(&["--varlink-fd", "2", "/run/x"]).is_err());
        assert!(parse(&["--varlink-fd", "x", "/run/x"]).is_err());
        assert!(parse(&[]).is_err());
    }
}
