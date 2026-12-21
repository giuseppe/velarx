// SPDX-License-Identifier: Apache-2.0
//! The start of the container: its creation by the OCI runtime, the
//! checkpoint and restore, the start, a stop, and what the monitor tells
//! the service manager meanwhile.

use super::*;

impl Monitor {
    /// Run `crun create`, keep the standard streams of the container.
    pub(super) fn create(&mut self) -> io::Result<()> {
        let cfg = &self.cfg;
        let tty = cfg.tty;
        let passthrough = cfg.log.driver == LogDriver::Passthrough;

        // A restart finds them mounted.
        if let (Some(image), None) = (&cfg.image, &self.rootfs) {
            self.rootfs = Some(
                super::super::image::mount(image, &self.dir_path).map_err(|e| {
                    io::Error::new(e.kind(), format!("{}{e}", crate::container::MONITOR_SETUP))
                })?,
            );
            velarx_base::trace::point("monitor rootfs mounted");
        }
        // (a restart looks the places inside volumes up again)
        if let (Some(image), Some(rootfs), true) = (&cfg.image, &mut self.rootfs, self.restarted) {
            rootfs.remount_subpath_volumes(image).map_err(|e| {
                io::Error::new(e.kind(), format!("{}{e}", crate::container::MONITOR_SETUP))
            })?;
        }
        // A restart holds them already.  (after the mount: the limit of open
        // files is raised for the ports over what the layers hold)
        if self.held_ports.is_empty() && !cfg.hold_ports.is_empty() {
            let specs = cfg
                .hold_ports
                .iter()
                .map(|p| velarx_wire::addr::PortSpec::parse(p).map_err(io::Error::other))
                .collect::<io::Result<Vec<_>>>()?;
            self.held_ports = velarx_wire::addr::hold_ports(&specs)?;
        }
        if let (Some(public), None) = (&cfg.public_rootfs, &self.public_root) {
            self.public_root = Some(super::super::image::PublicRoot::bind(
                &cfg.bundle.join("rootfs"),
                public,
            )?);
        }

        let console = match (&cfg.console_socket, tty) {
            (Some(path), true) => {
                let _ = std::fs::remove_file(path);
                let l = net::socket_with(
                    AddressFamily::UNIX,
                    SocketType::STREAM,
                    SocketFlags::CLOEXEC,
                    None,
                )?;
                net::bind(&l, &SocketAddrUnix::new(path)?)?;
                net::listen(&l, 1)?;
                Some((l, path.clone()))
            }
            (None, true) => return Err(io::Error::other("a terminal needs a console socket")),
            _ => None,
        };

        // A checkpoint is restored once, at the first creation.
        let restore = self.restore.take();
        if restore.is_some() && tty {
            return Err(io::Error::other(
                "a container with a terminal cannot be restored",
            ));
        }
        let mut cmd = child_command(&cfg.runtime);
        cmd.args(&cfg.runtime_args)
            .arg("--root")
            .arg(&cfg.runtime_root);
        match &restore {
            // the restored init is reparented to this monitor (subreaper);
            // the streams crun gets are those of the restored process
            // (CRIU's inherit-fd, from descriptors.json)
            Some((r, images)) => {
                // (the runtime is a child of this process: it reaches the
                // directory through the descriptor of this one.  CRIU mounts
                // a tmpfs in its work directory (the yard of the cgroups), and
                // a directory the engine opened is a mount of the engine's
                // mount namespace, not of this monitor's own (a mount cannot
                // be made on it): the work directory is the run directory,
                // opened by its path in this namespace)
                let images = format!("/proc/{}/fd/{}", std::process::id(), images.as_raw_fd());
                cmd.arg("restore")
                    .arg("--detach")
                    .arg("--image-path")
                    .arg(&images)
                    .arg("--work-path")
                    .arg(&self.dir_path);
                if r.tcp_established {
                    cmd.arg("--tcp-established");
                }
                if r.tcp_close {
                    cmd.arg("--tcp-close");
                }
                if r.file_locks {
                    cmd.arg("--file-locks");
                }
                // the labels of this container, not those in the images
                for arg in restore_lsm_args(&cfg.bundle.join("config.json"))? {
                    cmd.arg(arg);
                }
            }
            None => {
                cmd.arg("create");
                if cfg.no_new_keyring {
                    cmd.arg("--no-new-keyring");
                }
            }
        }
        let (bundle, spec) = match (&self.restart_spec, &restore) {
            (Some(spec), None) if cfg.create_config => {
                cmd.arg("--config").arg(spec);
                (cfg.bundle.clone(), spec.clone())
            }
            (Some(spec), None) => (
                spec.parent()
                    .map_or_else(|| cfg.bundle.clone(), Path::to_path_buf),
                spec.clone(),
            ),
            _ => (cfg.bundle.clone(), cfg.bundle.join("config.json")),
        };
        // The spec joins the namespace by the descriptor of this process, the
        // parent of the runtime (a descriptor the runtime inherits is not one
        // it keeps).  A restart spec names its own.
        if let (Some(netns), None) = (&self.netns, &self.restart_spec) {
            let path = velarx_nsid::path_in(std::process::id(), netns.as_raw_fd());
            crate::network::spec_netns::set_spec_netns(&spec, Path::new(&path))?;
        }
        if self.restart_spec.is_none() && !self.pod_ns.is_empty() {
            let paths: Vec<(&str, String)> = cfg
                .pod_ns
                .iter()
                .zip(&self.pod_ns)
                .map(|(kind, fd)| {
                    let path = velarx_nsid::path_in(std::process::id(), fd.as_raw_fd());
                    (kind.as_str(), path)
                })
                .collect();
            crate::network::spec_netns::join_spec_namespaces(&spec, &paths)?;
        }
        // The `/dev/shm` the monitor holds is mounted for the runtime only,
        // on a directory of the run directory the spec binds (`HeldShm`).
        let held_shm = match &self.shm {
            Some(shm) => {
                let held = HeldShm::new(&self.dir_path)?;
                if self.restart_spec.is_none() {
                    crate::container::spec_file::bind_shm(&spec, held.source())?;
                }
                let (shm, at) = (shm.as_raw_fd(), held.at.clone());
                velarx_sys::spawn::pre_exec(&mut cmd, move |child| attach_shm(child, shm, &at));
                Some(held)
            }
            None => None,
        };
        cmd.arg("--bundle")
            .arg(&bundle)
            .arg("--pid-file")
            .arg(self.dir_path.join(proto::PID_FILE));
        self.run_process = std::fs::read(&spec)
            .ok()
            .and_then(|s| serde_json::from_slice::<serde_json::Value>(&s).ok())
            .map(|mut s| s["process"].take());
        if let Some((_, path)) = &console {
            cmd.arg("--console-socket").arg(path);
        }
        // The descriptors the runtime inherits are those for the container
        // (3, 4, ...), which `--preserve-fds` counts: it closes the others.
        if !self.preserved.is_empty() {
            cmd.arg("--preserve-fds")
                .arg(self.preserved.len().to_string());
            let fds: Vec<i32> = self.preserved.iter().map(|f| f.as_raw_fd()).collect();
            let holes = cfg.preserve_holes.clone();
            velarx_sys::spawn::pre_exec(&mut cmd, move |child| {
                child.place_fds(&fds, 3)?;
                for &hole in &holes {
                    child.close(3 + hole as i32);
                }
                Ok(())
            });
        }
        cmd.arg(&cfg.id);
        if cfg.sdnotify == SdNotify::Container {
            // The directory is mounted in the container by its spec.
            let notify_dir = self.dir_path.join(proto::NOTIFY_DIR);
            std::fs::create_dir_all(&notify_dir)?;
            std::fs::set_permissions(
                &notify_dir,
                std::os::unix::fs::PermissionsExt::from_mode(0o755),
            )?;
            self.notify_sock = Some(notify::bind(
                &notify_dir.join(proto::NOTIFY_SOCKET),
                cfg.notify_label.as_deref(),
            )?);
        }

        // (the first creation: the runs after it find the socket as it is)
        if let (Some(n), None) = (&cfg.seccomp_notifier, &self.notifier) {
            self.notifier = Some(super::super::notifier::Notifier::start(&cfg.id, n)?);
        }
        if let Some(n) = &self.notifier {
            n.expect_own();
        }

        // What the init of the container inherits.
        let (err_r, err_w) = pipe()?;
        set_nonblocking(&err_r)?;
        let mut out_r = None;
        let mut stdin_w = None;
        if tty {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(err_w));
        } else if passthrough {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
            drop(err_w);
        } else {
            let (o_r, o_w) = pipe()?;
            set_nonblocking(&o_r)?;
            out_r = Some(o_r);
            cmd.stdout(Stdio::from(o_w)).stderr(Stdio::from(err_w));
            if cfg.stdin_open {
                let (i_r, i_w) = pipe()?;
                set_nonblocking(&i_w)?;
                stdin_w = Some(i_w);
                cmd.stdin(Stdio::from(i_r));
            } else {
                cmd.stdin(Stdio::null());
            }
        }
        velarx_sys::spawn::pre_exec(&mut cmd, |child| child.unblock_signals());
        let child = spawn_child(&mut cmd, cfg)?;
        // Our copies of the descriptors the container got.
        drop(cmd);
        let cpidfd = velarx_sys::pidfd::open_child(child.id() as i32)?;
        drop(child);

        let mut pty = None;
        let mut crun_text = Vec::new();
        let deadline = after(RUNTIME_TIMEOUT);
        // (a closed standard error, as with `passthrough`, is not polled
        // again, and a runtime that was killed is waited for without a
        // time: its end is the event)
        let (mut err_open, mut killed) = (true, false);
        let status = loop {
            let left = if killed {
                -1
            } else {
                poll_ms(deadline.saturating_duration_since(now()))
            };
            let mut fds = vec![PollFd::new(&cpidfd, PollFlags::IN)];
            if err_open {
                fds.push(PollFd::new(&err_r, PollFlags::IN));
            }
            if let Some((l, _)) = &console {
                fds.push(PollFd::new(l, PollFlags::IN));
            }
            let n = proto::poll(&mut fds, left)?;
            let flags: Vec<PollFlags> = fds.iter().map(|f| f.revents()).collect();
            drop(fds);
            let console_at = 1 + usize::from(err_open);
            if err_open && !flags[1].is_empty() {
                err_open = !read_some(&err_r, &mut crun_text, 16 * 1024);
            }
            if flags.get(console_at).is_some_and(|f| !f.is_empty()) {
                if let Some((l, _)) = &console {
                    if let Ok(conn) = net::accept_with(l, SocketFlags::CLOEXEC) {
                        pty = receive_fd(&conn).or(pty);
                    }
                }
            }
            if n == 0 && !killed {
                let _ = rustix::process::pidfd_send_signal(&cpidfd, rustix::process::Signal::KILL);
                killed = true;
            }
            if let Some(st) = velarx_sys::pidfd::reap(&cpidfd)? {
                break st;
            }
        };
        drop(held_shm);
        read_some(&err_r, &mut crun_text, 16 * 1024);
        if let Some((_, path)) = &console {
            if pty.is_none() && status == 0 {
                // The terminal is sent before crun exits: it is in the queue.
                if let Some((l, _)) = &console {
                    if let Ok(conn) =
                        net::accept_with(l, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)
                    {
                        pty = receive_fd(&conn);
                    }
                }
            }
            let _ = std::fs::remove_file(path);
        }
        if status != 0 {
            let text = String::from_utf8_lossy(&crun_text).trim().to_string();
            let what = if restore.is_some() {
                "restore"
            } else {
                "create"
            };
            return Err(io::Error::other(if text.is_empty() {
                format!(
                    "{} {what} exited with status {status}",
                    cfg.runtime.display()
                )
            } else if restore.is_some() {
                format!("restore: {text}")
            } else {
                text
            }));
        }
        if !crun_text.is_empty() {
            diag(&format!(
                "runtime: {}",
                String::from_utf8_lossy(&crun_text).trim()
            ));
        }

        let pid: i32 = std::fs::read_to_string(self.dir_path.join(proto::PID_FILE))?
            .trim()
            .parse()
            .map_err(|_| io::Error::other("the runtime wrote no valid pid"))?;
        // The runtime's init is the monitor's child (it is the subreaper):
        // an unreaped child keeps its pid, so the pid file names it, and
        // anything else is not signalled.
        let pidfd = velarx_sys::pidfd::open_child(pid).map_err(|e| {
            io::Error::other(format!(
                "the pid {pid} of the runtime is not a child of the monitor: {e}"
            ))
        })?;
        CONTAINER_PIDFD.store(pidfd.as_raw_fd(), Ordering::Relaxed);
        self.init = Some(Init { pid, pidfd });
        // (when it started: a process that has its pid later, with the same root
        // as a container made from a directory, is not taken for it)
        if let Err(e) = super::super::initrec::write(&self.dir_path, pid) {
            diag(&format!("cannot record the start of the init: {e}"));
        }
        if let Some(path) = &cfg.pid_file {
            write_pid_file(path, pid)?;
        }
        self.keep_netns(pid);
        if self.restart_spec.is_none() {
            self.prepare_restarts(pid);
        }

        if tty {
            let pty =
                pty.ok_or_else(|| io::Error::other("the runtime did not send the terminal"))?;
            set_nonblocking(&pty)?;
            self.pty = Some(pty);
        } else {
            self.out_r = out_r;
            if !passthrough {
                self.err_r = Some(err_r);
            }
            self.stdin_w = stdin_w;
        }
        Ok(())
    }

    /// `crun checkpoint`: the container's processes go to the images of
    /// CRIU in the directory `req.image_dir` names; unless they are left running CRIU ends
    /// them, and that end is a checkpoint, not a reason to restart.
    pub(super) fn checkpoint(
        &mut self,
        req: &velarx_wire::monitor::proto::CheckpointRequest,
        fds: &[OwnedFd],
    ) -> Vec<u8> {
        if [Some(req.image_dir), req.parent_dir]
            .into_iter()
            .flatten()
            .filter_map(|at| fds.get(at as usize))
            .any(|fd| !is_dir(fd))
        {
            return error_reply(
                error::INVALID_ARGUMENT,
                "the images of a checkpoint are not a directory",
            );
        }
        let place = |at: u32| {
            fds.get(at as usize).map(|fd| {
                // (the runtime is another process: it reaches the directory
                // through the monitor's own table)
                format!("/proc/{}/fd/{}", std::process::id(), fd.as_raw_fd())
            })
        };
        let Some(image) = place(req.image_dir) else {
            return error_reply(
                error::INVALID_ARGUMENT,
                format!("no descriptor {} among those of the call", req.image_dir),
            );
        };
        // (CRIU takes the images to build on relative to the images: where
        // the one directory is from the other, as the descriptors name them)
        let parent = match req.parent_dir {
            None => None,
            Some(at) => {
                let (Some(from), Some(to)) =
                    (fds.get(req.image_dir as usize), fds.get(at as usize))
                else {
                    return error_reply(
                        error::INVALID_ARGUMENT,
                        "the directory of the images to build on is not among the descriptors",
                    );
                };
                match (fd_path(from), fd_path(to)) {
                    (Ok(from), Ok(to)) => Some(relative_path(&from, &to)),
                    (Err(e), _) | (_, Err(e)) => {
                        return error_reply(
                            error::INVALID_ARGUMENT,
                            format!("the directories of the images: {e}"),
                        )
                    }
                }
            }
        };
        if !self.running() || self.init.is_none() {
            return error_reply(error::NOT_RUNNING, "the container is not running");
        }
        if self.cfg.tty {
            return error_reply(
                error::INVALID_ARGUMENT,
                "a container with a terminal cannot be checkpointed",
            );
        }
        let saved = (self.stop_requested, self.asked_to_stop);
        if !req.leave_running && !req.pre_dump {
            // before CRIU kills the init
            self.stop_requested = true;
            self.asked_to_stop = true;
            self.checkpointed = true;
            self.cancel_restart();
        }
        let id = self.cfg.id.clone();
        let mut args = vec![
            "checkpoint",
            "--image-path",
            image.as_str(),
            "--work-path",
            image.as_str(),
        ];
        if req.leave_running {
            args.push("--leave-running");
        }
        if req.tcp_established {
            args.push("--tcp-established");
        }
        if req.file_locks {
            args.push("--file-locks");
        }
        if req.pre_dump {
            args.push("--pre-dump");
        }
        let parent = parent.map(|p| p.to_string_lossy().into_owned());
        if let Some(parent) = &parent {
            args.extend(["--parent-path", parent.as_str()]);
        }
        args.push(&id);
        let result = run_runtime(&self.cfg, &args);
        match result {
            Ok((true, _)) => encode_reply(
                &StatusReply {
                    status: self.status(),
                },
                false,
            ),
            other => {
                (self.stop_requested, self.asked_to_stop) = saved;
                self.checkpointed = false;
                error_reply(
                    error::FAILED,
                    match other {
                        Ok((_, text)) => format!("checkpoint: {}", text.trim()),
                        Err(e) => format!("checkpoint: {e}"),
                    },
                )
            }
        }
    }

    /// `crun start`, once.
    pub(super) fn start(&mut self) -> io::Result<()> {
        if self.state != RunState::Created {
            return Err(io::Error::other("the container was already started"));
        }
        self.pending_start = None;
        // (the kills of the cgroup are counted from before the process
        // runs: one that is killed at once is not taken for the past)
        self.oom_watch = OomWatch::open(self.init.as_ref().map_or(0, |i| i.pid));
        let id = self.cfg.id.clone();
        let (ok, text) = run_runtime(&self.cfg, &["start", &id])?;
        if !ok {
            return Err(io::Error::other(format!("start: {text}")));
        }
        velarx_base::trace::point("monitor started");
        self.mark_started();
        Ok(())
    }

    /// The container runs (started, or restored): its time limit, health
    /// checks and readiness, and the event.
    pub(super) fn mark_started(&mut self) {
        let started_ns = logfmt::now_ns();
        self.state = RunState::Running;
        self.started_ns = Some(started_ns);
        self.started_at = Some(Instant::now());
        let pid = self.init.as_ref().map_or(0, |i| i.pid);
        if self.oom_watch.is_none() {
            // (a restore: its processes ran before they were watched)
            self.oom_watch = OomWatch::open(pid);
        }
        self.run_deadline = self.cfg.timeout_secs.map(|s| after(Duration::from_secs(s)));
        if let Some(h) = self.cfg.health.as_ref().filter(|h| h.command().is_some()) {
            let tracker = Tracker::for_config(h, started_ns);
            // The startup check first, at its own interval.
            let first = match &h.startup {
                Some(s) if tracker.in_startup() => Some(s.interval()),
                _ => h.interval(),
            };
            self.tracker = Some(tracker);
            self.health_next = after_interval(first);
        }
        match self.cfg.sdnotify {
            SdNotify::Conmon => {
                self.ready_sent = true;
                self.notify_service_manager(&format!("READY=1\n{}", self.main_pid_line()));
            }
            // The container says when it is ready; the unit's main process
            // is this monitor.
            SdNotify::Container => {
                self.notify_service_manager(&self.main_pid_line());
            }
            SdNotify::Healthy => {
                self.notify_service_manager(&self.main_pid_line());
                self.extend_start_timeout();
            }
            SdNotify::Ignore => {}
        }
        let restarted = std::mem::take(&mut self.restarted);
        self.broadcast_event(&Event::Started {
            pid,
            started_ns,
            restart_count: self.restarts.total,
            restarted,
        });
        // (what the start used and freed, which the monitor does not need
        // again while it waits)
        velarx_sys::system::release_free_heap();
    }

    /// The container has its own network namespace that the engine did not
    /// make (the runtime did, in a user namespace of the container's own):
    /// hold the one of its process, as the engine's descriptor is held for the
    /// others, so that the network the engine sets up outlives the process
    /// and the monitor can take it down.
    fn keep_netns(&mut self, pid: i32) {
        if self.netns.is_some() {
            return;
        }
        let makes_one = std::fs::read(self.cfg.bundle.join("config.json"))
            .ok()
            .and_then(|d| serde_json::from_slice::<serde_json::Value>(&d).ok())
            .and_then(|spec| {
                spec.pointer("/linux/namespaces")?
                    .as_array()?
                    .iter()
                    .find(|n| n.get("type").and_then(|t| t.as_str()) == Some("network"))
                    .map(|n| n.get("path").is_none())
            })
            .unwrap_or(false);
        if !makes_one {
            return;
        }
        match velarx_nsid::open_of(&pid.to_string(), velarx_nsid::Kind::Net) {
            Ok(fd) => {
                let fd = Arc::new(fd);
                // (the engine records it with the monitor as its holder)
                let at = self.dir_path.join(proto::NETNS_FD_FILE);
                if let Err(e) = std::fs::write(at, fd.as_raw_fd().to_string()) {
                    diag(&format!("cannot say which descriptor the network is: {e}"));
                }
                self.settler.set_netns(Some(fd.clone()));
                self.netns = Some(fd);
            }
            Err(e) => diag(&format!(
                "the network namespace of the container is not kept: {e}"
            )),
        }
    }

    /// After the first creation, when the container may be started again:
    /// keep the namespaces the next runs join, and write their spec.
    fn prepare_restarts(&mut self, pid: i32) {
        let health_restarts = self
            .cfg
            .health
            .as_ref()
            .is_some_and(|h| h.on_failure == OnFailure::Restart);
        if !self.cfg.restart.possible(health_restarts) {
            return;
        }
        let result = (|| -> io::Result<Option<PathBuf>> {
            let spec: serde_json::Value = match std::fs::read(self.cfg.bundle.join("config.json")) {
                Ok(data) => serde_json::from_slice(&data).map_err(io::Error::other)?,
                // A runtime that takes no spec from the bundle.
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            self.pinned = super::super::restart::pin(&spec, pid)?;
            if self.pinned.is_empty() {
                return Ok(None);
            }
            let mut spec = self.pinned.restart_spec(&spec, std::process::id());
            let path = if self.cfg.create_config {
                std::path::absolute(self.dir_path.join(RESTART_SPEC))?
            } else {
                // (a bundle of its own: the root is found from it no more)
                if let Some(root) = spec.pointer_mut("/root/path") {
                    if let Some(rel) = root.as_str().filter(|p| !p.starts_with('/')) {
                        let abs = std::path::absolute(self.cfg.bundle.join(rel))?;
                        *root = abs.to_string_lossy().into_owned().into();
                    }
                }
                let dir = std::path::absolute(self.dir_path.join(RESTART_BUNDLE))?;
                std::fs::create_dir_all(&dir)?;
                dir.join("config.json")
            };
            crate::container::spec_file::write(&path, &spec)?;
            Ok(Some(path))
        })();
        match result {
            Ok(path) => self.restart_spec = path,
            Err(e) => diag(&format!(
                "the namespaces of the container cannot be kept for its restarts: {e}"
            )),
        }
    }

    /// The start failed: kill the init and record an exit.
    pub(super) fn abort_start(&mut self, why: &str) {
        diag(&format!("start failed: {why}"));
        if let Some(init) = &self.init {
            let _ = rustix::process::pidfd_send_signal(&init.pidfd, rustix::process::Signal::KILL);
        }
    }

    /// Stop the container: no restart for the exit that follows (a restart
    /// that waits is not made), a paused one is resumed first, `signal`
    /// through the pidfd of the init, then SIGKILL after `timeout` (at once
    /// for zero; a stop under way keeps the earlier deadline).  `asked`: the
    /// monitor was told to stop (not a failed health check).
    pub(super) fn stop(&mut self, signal: i32, timeout: Duration, asked: bool) {
        self.stop_requested = true;
        self.asked_to_stop |= asked;
        // (the restart policy says no: the run that ended is the last one)
        self.cancel_restart();
        if self.exited.is_some() {
            return;
        }
        // (a frozen container would not get the signal)
        if self.paused {
            self.freeze(false);
        }
        let deadline = after(timeout);
        self.stop_kill_at = Some(self.stop_kill_at.map_or(deadline, |d| d.min(deadline)));
        if let Some(init) = &self.init {
            if timeout.is_zero() {
                self.kill_init();
                self.killed = true;
                self.stop_kill_at = None;
            } else {
                let _ = sys::pidfd_send_signal(&init.pidfd, signal);
            }
        }
    }

    /// Reap the orphans that became ours, but not the children that a
    /// pidfd is waiting for, nor any while a runtime is still starting a
    /// command: that command may be one of them.  Nor any while the exit
    /// job runs: the plugins it starts are waited for by it.
    pub(super) fn reap_strays(&mut self) {
        loop {
            let Some(pid) = sys::peek_zombie() else {
                self.reap_pending = false;
                return;
            };
            // A child somebody waits for through its pidfd is theirs.
            let known = self.init.as_ref().is_some_and(|i| i.pid == pid)
                || self.execs.iter().any(|e| e.pid == pid || e.starting())
                || self.settler.spawning();
            if known {
                self.reap_pending = true;
                return;
            }
            let Some(p) = Pid::from_raw(pid) else {
                return;
            };
            let _ = rustix::process::waitpid(Some(p), rustix::process::WaitOptions::NOHANG);
        }
    }

    /// While the container is not healthy the unit is still starting: ask
    /// for more time before the manager's timeout runs out.
    pub(super) fn extend_start_timeout(&mut self) {
        self.notify_service_manager(&format!("EXTEND_TIMEOUT_USEC={}\n", EXTEND_USEC));
        self.extend_next = Some(now() + Duration::from_micros(EXTEND_USEC / 2));
    }

    pub(super) fn notify_service_manager(&self, message: &str) {
        if message.is_empty() {
            return;
        }
        if let Some(t) = self.notify_target.as_deref() {
            if let Err(e) = velarx_wire::sdnotify::notify_to(t.as_bytes(), message) {
                diag(&format!("sd_notify: {e}"));
            }
        }
    }

    /// Pass on what the container sent to its notification socket.
    pub(super) fn forward_notifications(&mut self) {
        let Some(sock) = &self.notify_sock else {
            return;
        };
        let target = self.notify_target.clone();
        let mut buf = vec![0u8; notify::MAX_DATAGRAM];
        for _ in 0..64 {
            let n = match net::recv(sock, &mut buf[..], net::RecvFlags::DONTWAIT) {
                Ok((n, _)) => n,
                Err(rustix::io::Errno::AGAIN) => return,
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => {
                    diag(&format!("sd_notify: reading the notification socket: {e}"));
                    return;
                }
            };
            if let (Some(t), Some(data)) = (&target, notify::filter(&buf[..n])) {
                if let Err(e) = String::from_utf8(data)
                    .map_err(io::Error::other)
                    .and_then(|d| velarx_wire::sdnotify::notify_to(t.as_bytes(), &d))
                {
                    diag(&format!("sd_notify: {e}"));
                }
            }
        }
    }

    pub(super) fn kill_init(&mut self) {
        if let (Some(init), None) = (&self.init, self.exited) {
            let _ = rustix::process::pidfd_send_signal(&init.pidfd, rustix::process::Signal::KILL);
        }
    }
}

/// The `/dev/shm` of the runtime: a clone of the held tmpfs, mounted on
/// [`HELD_SHM`] of the run directory in a mount namespace of the runtime's
/// own (no other process sees it, and it goes away with the runtime, the
/// container's own namespace leaves it with the old root), which the spec
/// binds.  A path a runtime and CRIU bind as any directory.
///
/// The directory is a mount of its own while the runtime runs, a bind on
/// itself in the monitor's namespace: the only mount the runtime's
/// namespace makes a slave, so that the clone stacked on it reaches nobody
/// while every other mount keeps its peers (the source of a `shared` or
/// `rshared` volume is one, which the container's mounts reach the host
/// through).  In the host's namespace (a monitor whose mounts reach the
/// host) the bind is copied to the namespaces that receive from it, as the
/// root file system is, and its unmount takes the copies; one a killed
/// monitor left goes with the run directory's mounts.  Both go once the
/// runtime exits.
///
/// [`HELD_SHM`]: crate::container::spec_file::HELD_SHM
struct HeldShm {
    dir: PathBuf,
    at: std::ffi::CString,
}

impl HeldShm {
    fn new(dir_path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::path::absolute(dir_path.join(crate::container::spec_file::HELD_SHM))?;
        // (one left by a monitor that ended while the runtime ran is taken again)
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let at =
            std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
        if let Err(e) = rustix::mount::mount_bind(at.as_c_str(), at.as_c_str()) {
            let _ = std::fs::remove_dir(&dir);
            let msg = format!("bind {} on itself: {e}", dir.display());
            return Err(io::Error::new(io::Error::from(e).kind(), msg));
        }
        Ok(Self { dir, at })
    }

    fn source(&self) -> &str {
        self.at.to_str().unwrap_or_default()
    }
}

impl Drop for HeldShm {
    fn drop(&mut self) {
        use rustix::mount::{unmount, UnmountFlags};
        if let Err(e) = unmount(self.at.as_c_str(), UnmountFlags::empty()) {
            if let Err(e2) = unmount(self.at.as_c_str(), UnmountFlags::DETACH) {
                diag(&format!("cannot unmount {}: {e}, {e2}", self.dir.display()));
            }
        }
        if let Err(e) = std::fs::remove_dir(&self.dir) {
            diag(&format!("cannot remove {}: {e}", self.dir.display()));
        }
    }
}

/// In the child that runs the runtime: a mount namespace of its own, where
/// the bind on `at` (`HeldShm`), and only it, is made a slave (what is
/// mounted on it reaches nobody; every other mount keeps its peers), with a
/// clone of the held tmpfs `shm` on it.  Async-signal-safe: system calls
/// only.
fn attach_shm(child: &velarx_sys::spawn::InChild, shm: i32, at: &std::ffi::CStr) -> io::Result<()> {
    use rustix::mount::{mount_change, MountPropagationFlags};
    velarx_sys::ns::unshare(rustix::thread::UnshareFlags::NEWNS)?;
    mount_change(at, MountPropagationFlags::DOWNSTREAM)?;
    child.mount_clone_at(shm, at)
}
