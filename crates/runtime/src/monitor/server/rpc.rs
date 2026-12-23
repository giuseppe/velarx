// SPDX-License-Identifier: Apache-2.0
//! The varlink calls of the monitor: the messages of a client, the table
//! of what each call may do in each state of the container, and the
//! replies that describe it.

use super::*;

impl Monitor {
    /// Serve the boot connection `id` until `Create`, its first call, is
    /// answered (an error when the connection ends before).
    pub(super) fn serve_create(&mut self, id: u64) -> io::Result<()> {
        let conn = self
            .client(id)
            .ok_or_else(|| io::Error::other("no boot connection"))?
            .conn()
            .try_clone_to_owned()?;
        while self.created == Created::Waiting {
            if self.client(id).is_none_or(|c| c.gone || c.hung_up) {
                return Err(io::Error::other(
                    "the boot connection ended before `Create`",
                ));
            }
            let mut fds = [PollFd::new(&conn, PollFlags::IN)];
            match rustix::event::poll(&mut fds, None) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            let revents = fds[0].revents();
            self.handle_client(id, revents);
        }
        Ok(())
    }

    /// `Create`: make the container, or restore it, and the files a service
    /// manager waits for before the answer that lets `run -d` return.
    fn create_call(&mut self, id: u64, p: velarx_wire::monitor::proto::CreateParams) -> Vec<u8> {
        if self.created != Created::Waiting {
            return error_reply(error::INVALID_STATE, "the container was created already");
        }
        let mut received = self
            .client(id)
            .map(|c| c.take_received())
            .unwrap_or_default();
        if let Some(r) = p.restore {
            let at = r.image_dir as usize;
            if at >= received.len() {
                self.created = Created::Failed;
                return error_reply(
                    error::INVALID_ARGUMENT,
                    "restore: the directory of the images is not among the descriptors",
                );
            }
            let dir = received.swap_remove(at);
            if !is_dir(&dir) {
                self.created = Created::Failed;
                return error_reply(
                    error::INVALID_ARGUMENT,
                    "restore: the images are not a directory",
                );
            }
            self.restore = Some((r, dir));
        }
        let restored = self.restore.is_some();
        // --conmon-pidfile: the pid that stays (after leaving the parent),
        // once there is a container
        let created = match self.cfg.hold {
            true => Ok(()),
            false => self.create(),
        };
        velarx_base::trace::point("monitor created");
        let created = created.and_then(|()| match &self.cfg.monitor_pid_file {
            Some(path) => write_pid_file(path, rustix::process::getpid().as_raw_nonzero().get()),
            None => Ok(()),
        });
        // A monitor that left its parent (a unit's) has a pid of its own: the
        // one a unit made by `generate systemd` waits for
        let created = created.and_then(|()| {
            if self.cfg.leave_parent {
                write_pid_file(
                    &self.dir_path.join(super::super::MONITOR_PID_FILE),
                    rustix::process::getpid().as_raw_nonzero().get(),
                )
            } else {
                Ok(())
            }
        });
        match created {
            Ok(()) => {
                self.created = Created::Done;
                if restored {
                    // it runs: the answer says so, then the event follows
                    self.state = RunState::Running;
                    self.restored = true;
                }
                encode_reply(
                    &StatusReply {
                        status: self.status(),
                    },
                    false,
                )
            }
            Err(e) => {
                diag(&format!("create failed: {e}"));
                // (a restore that failed half way: what CRIU restored and the
                // state of the runtime go, the pid file may be missing; or the
                // runtime made it and a pid file could not be written)
                if restored || self.init.is_some() {
                    self.kill_init();
                    forget_failed(&self.cfg);
                }
                self.created = Created::Failed;
                error_reply(error::FAILED, e.to_string())
            }
        }
    }

    /// Where the container is in its life, as clients are told.
    pub(super) fn run_state(&self) -> RunState {
        run_state_of(velarx_monitor_core::run_state(
            phase(self.state),
            self.removing_created,
            self.settler.removing(),
            self.running(),
            self.paused,
            self.stop_requested || self.asked_to_stop,
        ))
    }

    pub(super) fn status(&self) -> Status {
        Status {
            state: self.run_state(),
            plan: self.plan,
            pid: self.init.as_ref().map(|i| i.pid),
            started_ns: self.started_ns,
            exit: self.exit.clone(),
            oom: self.oom,
            health: self.tracker.as_ref().map(|t| t.health.clone()),
            restart_count: self.restarts.total,
            restarting: self.restart.as_ref().map(|r| r.exit.clone()),
            settled: self.settled_told.clone(),
        }
    }

    /// What every version of the monitor answers.
    pub(super) fn core_status(&self) -> CoreStatus {
        let last = self
            .exit
            .as_ref()
            .or(self.restart.as_ref().map(|r| &r.exit));
        CoreStatus {
            state: match self.run_state() {
                RunState::Created => CoreState::Created,
                // (the init exited and its output drains: nothing runs)
                RunState::Running if self.exited.is_some() => CoreState::Exited,
                RunState::Running => CoreState::Running,
                RunState::Paused => CoreState::Paused,
                RunState::Stopping => CoreState::Stopping,
                RunState::Exited | RunState::Removing | RunState::Removed => CoreState::Exited,
            },
            pid: self.init.as_ref().map(|i| i.pid),
            exit_code: last.map(|e| e.code),
            finished_ns: last.map(|e| e.finished_ns),
            recorded: self.exit.is_some() && self.settler.exit_done(now()),
        }
    }

    /// One message of a client.
    pub(super) fn handle_message(&mut self, id: u64, bytes: &[u8]) {
        let t = now();
        let Some(c) = self.client(id) else { return };
        if c.closing.is_some() || c.gone {
            return;
        }
        c.since = t;
        let call = match iface::parse_request(bytes) {
            Ok(call) => call,
            Err(why) => {
                diag(&format!("a client sent no call ({why}): dropped"));
                c.gone = true;
                return;
            }
        };
        if c.stream && !call.oneway {
            // (its reply would come after the end of the stream)
            diag("a client called during a stream without `oneway`: dropped");
            c.gone = true;
            return;
        }
        // (a stop would thaw the container under the client that holds it
        // frozen)
        let waits = matches!(call.request, Ok(Request::Stop(_) | Request::Remove(_)));
        if waits && self.pause_holder.is_some() && self.running() {
            self.deferred.push((id, call));
            return;
        }
        self.answer(id, call);
    }

    /// Do a call and send its reply.
    fn answer(&mut self, id: u64, call: Call) {
        let oneway = call.oneway;
        if let Some(reply) = self.call(id, call) {
            if !oneway {
                let t = now();
                if let Some(c) = self.client(id) {
                    c.reply(reply, t);
                }
            }
        }
    }

    /// The calls that waited for the end of a held pause, once it ended (or
    /// the container did).
    pub(super) fn do_deferred(&mut self) {
        if self.deferred.is_empty() || (self.pause_holder.is_some() && self.running()) {
            return;
        }
        for (id, call) in std::mem::take(&mut self.deferred) {
            // (a client that went away asked all the same)
            self.answer(id, call);
        }
    }

    /// Do a call: its reply, or none when it comes later (or never: a
    /// stream answers by itself).
    fn call(&mut self, id: u64, call: Call) -> Option<Vec<u8>> {
        let Call { request, more, .. } = call;
        let request = match request {
            Ok(r) => r,
            Err(Refusal::MethodNotFound(m)) => {
                return Some(encode_error(
                    error::METHOD_NOT_FOUND,
                    &iface::MethodName { method: &m },
                ))
            }
            Err(Refusal::InvalidParameter(p)) => {
                return Some(encode_error(
                    error::INVALID_PARAMETER,
                    &iface::InvalidParameter { parameter: &p },
                ))
            }
        };
        let expected_more = |name: &str| {
            Some(encode_error(
                error::EXPECTED_MORE,
                &iface::MethodName { method: name },
            ))
        };
        let status = |m: &Monitor| encode_reply(&StatusReply { status: m.status() }, false);
        let empty = || encode_reply(&Empty {}, false);
        // (the boot connection is served alone until it creates the
        // container: anything else it asks first is refused, and it ends)
        let is_create = matches!(request, Request::Create(_));
        if !velarx_monitor_core::boot_admits(self.created == Created::Waiting, is_create) {
            self.created = Created::Failed;
            return Some(error_reply(
                error::INVALID_STATE,
                "the first call of the boot connection is Create",
            ));
        }
        match request {
            Request::GetInfo => Some(encode_reply(
                &Info {
                    version: env!("CARGO_PKG_VERSION").into(),
                    commit: velarx_base::buildinfo::commit().into(),
                    core: iface::CORE,
                    digest: iface::interface_digest(),
                    id: self.cfg.id.clone(),
                },
                false,
            )),
            Request::ServiceGetInfo => Some(encode_reply(
                &iface::ServiceInfo {
                    vendor: "velarx",
                    product: "velarx-monitor",
                    version: env!("CARGO_PKG_VERSION"),
                    url: env!("CARGO_PKG_REPOSITORY"),
                    interfaces: ["org.varlink.service", iface::INTERFACE],
                },
                false,
            )),
            Request::ServiceGetInterfaceDescription(p) => {
                Some(if p.interface == iface::INTERFACE {
                    encode_reply(
                        &iface::Description {
                            description: iface::DEFINITION,
                        },
                        false,
                    )
                } else {
                    encode_error(
                        error::INTERFACE_NOT_FOUND,
                        &iface::InterfaceName {
                            interface: &p.interface,
                        },
                    )
                })
            }
            Request::Create(p) => Some(self.create_call(id, p)),
            Request::Subscribe => {
                if !more {
                    return expected_more(<iface::Subscribe as Method>::NAME);
                }
                let first = encode_reply(
                    &Subscribed {
                        status: Some(self.status()),
                        event: None,
                    },
                    true,
                );
                let t = now();
                if let Some(c) = self.client(id) {
                    c.kind = Kind::Daemon;
                    c.stream = true;
                    c.reply(first, t);
                }
                None
            }
            Request::Status => Some(status(self)),
            Request::Start(p) => Some(self.start_call(p.attach_wait_ms)),
            Request::Stop(p) => {
                if !velarx_monitor_core::stop_admits(phase(self.state)) {
                    return Some(error_reply(
                        error::INVALID_STATE,
                        "the container was not started: quit the monitor instead",
                    ));
                }
                let signal = p.signal.unwrap_or(self.cfg.stop_signal);
                if !sys::valid_signal(signal) {
                    return Some(error_reply(
                        error::INVALID_ARGUMENT,
                        format!("invalid signal {signal}"),
                    ));
                }
                let timeout = p
                    .timeout_ms
                    .map_or(Duration::from_secs(self.cfg.stop_timeout_secs), |ms| {
                        Duration::from_millis(ms)
                    });
                self.stop(signal, timeout, true);
                self.stop_waiters.push(id);
                // The answer comes once the exit is recorded (now, if it is).
                self.answer_exit_waiters();
                None
            }
            Request::Remove(p) => self.remove_call(id, p),
            Request::Kill(p) => {
                if !sys::valid_signal(p.signal) {
                    return Some(error_reply(
                        error::INVALID_ARGUMENT,
                        format!("invalid signal {}", p.signal),
                    ));
                }
                let admitted = velarx_monitor_core::kill_admits(
                    self.init.is_some(),
                    self.exited.is_some(),
                    phase(self.state),
                );
                match &self.init {
                    Some(init) if admitted => {
                        // a kill of a user is a stop: no restart follows
                        self.stop_requested = true;
                        self.asked_to_stop = true;
                        let _ = sys::pidfd_send_signal(&init.pidfd, p.signal);
                        Some(empty())
                    }
                    _ => Some(error_reply(
                        error::NOT_RUNNING,
                        "the container is not running",
                    )),
                }
            }
            Request::Wait => {
                self.wait_waiters.push(id);
                self.answer_exit_waiters();
                None
            }
            Request::CoreStatus => Some(encode_reply(
                &CoreStatusReply {
                    status: self.core_status(),
                },
                false,
            )),
            Request::Quit => {
                if !velarx_monitor_core::quit_admits(phase(self.state)) {
                    return Some(error_reply(
                        error::INVALID_STATE,
                        format!(
                            "the container is {}, not created",
                            format!("{:?}", self.state).to_lowercase()
                        ),
                    ));
                }
                // (a monitor without a container: the one of that id is
                // another's)
                if !self.cfg.hold {
                    runtime_delete(&self.cfg);
                    crate::resctrl::remove_groups_of(&self.cfg.id);
                }
                self.done = true;
                Some(empty())
            }
            Request::Checkpoint(req) => {
                let fds = self
                    .client(id)
                    .map(|c| c.take_received())
                    .unwrap_or_default();
                Some(self.checkpoint(&req, &fds))
            }
            Request::Update(u) => {
                let fds = self
                    .client(id)
                    .map(|c| c.take_received())
                    .unwrap_or_default();
                Some(match self.update(u, &fds) {
                    Ok(()) => empty(),
                    Err((name, why)) => error_reply(name, why),
                })
            }
            Request::Pause(_) | Request::Resume => {
                let pause = matches!(request, Request::Pause(_));
                let held = matches!(&request, Request::Pause(p) if p.held);
                // (the pause of a former holder is over: this is another's)
                let not_its = !pause
                    && self.pause_holder != Some(id)
                    && self.client(id).is_some_and(|c| c.held_pause);
                if not_its || !velarx_monitor_core::pause_admits(pause, self.paused, self.running())
                {
                    return Some(error_reply(
                        error::INVALID_STATE,
                        if pause {
                            "the container is not running"
                        } else {
                            "the container is not paused"
                        },
                    ));
                }
                if !self.freeze(pause) {
                    return Some(error_reply(
                        error::FAILED,
                        if pause {
                            "the runtime could not freeze the container"
                        } else {
                            "the runtime could not thaw the container"
                        },
                    ));
                }
                if held {
                    self.pause_holder = Some(id);
                    if let Some(c) = self.client(id) {
                        c.held_pause = true;
                    }
                }
                Some(status(self))
            }
            Request::RunHealthCheck => {
                if !velarx_monitor_core::health_check_admits(
                    self.tracker.is_some(),
                    phase(self.state),
                    self.exited.is_some(),
                ) {
                    return Some(error_reply(
                        error::NO_HEALTH_CHECK,
                        "the container has no health check running",
                    ));
                }
                self.health_waiters.push(id);
                if self.health_run.is_none() {
                    self.health_next = None;
                    self.start_health_check();
                }
                // The answer comes with the result.
                None
            }
            Request::ReopenLog => Some(match self.logger.reopen() {
                Ok(()) => empty(),
                Err(e) => error_reply(error::FAILED, format!("reopen the log: {e}")),
            }),
            Request::Attach(a) => {
                if !more {
                    return expected_more(<Attach as Method>::NAME);
                }
                self.attach(id, a);
                None
            }
            Request::Exec(req) => {
                if !more {
                    return expected_more(<ExecRequest as Method>::NAME);
                }
                self.start_exec(id, req);
                None
            }
            Request::Resize(r) => {
                let has_terminal = self.pty.is_some();
                match self.exec_of(id) {
                    Some(e) => e.resize(r.rows, r.cols),
                    None if has_terminal => self.resize(r.rows, r.cols),
                    None => {
                        return Some(error_reply(
                            error::INVALID_STATE,
                            "the container has no terminal",
                        ))
                    }
                }
                Some(empty())
            }
            Request::Signal(p) => {
                if !sys::valid_signal(p.signal) {
                    return Some(error_reply(
                        error::INVALID_ARGUMENT,
                        format!("invalid signal {}", p.signal),
                    ));
                }
                match self.exec_of(id) {
                    Some(e) => e.signal(p.signal),
                    None => return Some(error_reply(
                        error::INVALID_STATE,
                        "Signal is for the connection of an exec session (a container gets Kill)",
                    )),
                }
                Some(empty())
            }
            Request::CloseStdin => {
                let c = self.client(id)?;
                let exec = match c.kind {
                    Kind::Exec => true,
                    Kind::Attach(_) => false,
                    _ => {
                        return Some(error_reply(
                            error::INVALID_ARGUMENT,
                            "CloseStdin is for the connection of an attach or exec session",
                        ))
                    }
                };
                c.input_eof_asked = true;
                if c.input.is_none() {
                    self.close_input_of(id, exec);
                }
                Some(empty())
            }
            Request::OpenInit => {
                let fd = match (&self.init, self.exited, self.state) {
                    (Some(init), None, RunState::Running) => init.pidfd.try_clone(),
                    _ => {
                        return Some(error_reply(
                            error::NOT_RUNNING,
                            "the container is not running",
                        ))
                    }
                };
                match fd {
                    Ok(fd) => {
                        let t = now();
                        if let Some(c) = self.client(id) {
                            c.reply_with(
                                encode_reply(&iface::InitReply { pidfd: 0 }, false),
                                vec![fd],
                                t,
                            );
                        }
                        None
                    }
                    Err(e) => Some(error_reply(error::FAILED, format!("pidfd: {e}"))),
                }
            }
            Request::HeldFd(p) => {
                let held = match p.role.as_str() {
                    iface::HELD_SHM => self.shm.as_ref(),
                    _ => {
                        return Some(error_reply(
                            error::INVALID_ARGUMENT,
                            format!("no descriptor of the role {:?}", p.role),
                        ))
                    }
                };
                let Some(held) = held else {
                    return Some(error_reply(
                        error::NOT_RUNNING,
                        format!("the monitor holds no {}", p.role),
                    ));
                };
                match held.try_clone() {
                    Ok(fd) => {
                        let t = now();
                        if let Some(c) = self.client(id) {
                            c.reply_with(
                                encode_reply(&iface::HeldFdReply { fd: 0 }, false),
                                vec![fd],
                                t,
                            );
                        }
                        None
                    }
                    Err(e) => Some(error_reply(error::FAILED, format!("{}: {e}", p.role))),
                }
            }
            Request::Detach => {
                match self.exec_of(id) {
                    // (its output, with no one to take it, is dropped)
                    Some(e) => e.detached = true,
                    None => {
                        return Some(error_reply(
                            error::INVALID_ARGUMENT,
                            "Detach is for the connection of an exec session",
                        ))
                    }
                }
                Some(empty())
            }
        }
    }

    /// `Start`.
    fn start_call(&mut self, attach_wait_ms: u64) -> Vec<u8> {
        if self.cfg.hold {
            return error_reply(error::INVALID_STATE, "a holding monitor starts nothing");
        }
        let started = |m: &Monitor| {
            encode_reply(
                &StartReply {
                    status: Some(m.status()),
                },
                false,
            )
        };
        if self.restart.is_some() {
            // Started by hand while the restart policy waits.
            self.restart_now();
            return match self.exit {
                None => started(self),
                Some(_) => error_reply(error::FAILED, "the container could not be started again"),
            };
        }
        if self.state != RunState::Created {
            return error_reply(
                error::INVALID_STATE,
                "the container is not in the created state",
            );
        }
        if attach_wait_ms > 0 {
            self.pending_start = Some(after(Duration::from_millis(attach_wait_ms)));
            return encode_reply(&StartReply { status: None }, false);
        }
        match self.start() {
            Ok(()) => started(self),
            Err(e) => {
                self.abort_start(&e.to_string());
                error_reply(error::FAILED, e.to_string())
            }
        }
    }

    /// The pause of a client that went without a `Resume` ends with it.  A
    /// runtime that fails to thaw the container is asked again.
    pub(super) fn end_abandoned_pause(&mut self) {
        let Some(holder) = self.pause_holder else {
            return;
        };
        if self.client(holder).is_some() || self.thaw_again.is_some_and(|at| now() < at) {
            return;
        }
        if !self.paused || !self.running() {
            self.pause_holder = None;
            self.thaw_again = None;
        } else if self.freeze(false) {
            diag("the client that paused the container is gone: resumed");
        } else {
            self.thaw_again = Some(after(THAW_RETRY));
        }
    }

    /// Freeze (or thaw) the container with the runtime; whether it did.
    pub(super) fn freeze(&mut self, pause: bool) -> bool {
        let id = self.cfg.id.clone();
        match run_runtime(&self.cfg, &[if pause { "pause" } else { "resume" }, &id]) {
            Ok((true, _)) => {
                self.paused = pause;
                self.pause_holder = None;
                self.thaw_again = None;
                if !pause && std::mem::take(&mut self.health_due) {
                    self.health_next = Some(now());
                }
                true
            }
            Ok((false, text)) => {
                diag(&format!(
                    "{}: {text}",
                    if pause { "pause" } else { "resume" }
                ));
                false
            }
            Err(e) => {
                diag(&format!("{}: {e}", if pause { "pause" } else { "resume" }));
                false
            }
        }
    }

    /// `Update`: change what the monitor was given.  The resources come
    /// first: what the runtime refuses changes nothing.  The error: its name
    /// and why.
    fn update(
        &mut self,
        u: velarx_wire::monitor::proto::MonitorUpdate,
        fds: &[OwnedFd],
    ) -> Result<(), (&'static str, String)> {
        // every descriptor the call names is there before anything changes
        let named = |at: u32| {
            fds.get(at as usize).ok_or((
                error::INVALID_ARGUMENT,
                format!("no descriptor {at} among those of the call"),
            ))
        };
        let resources = u.resources.map(named).transpose()?;
        let log_dir = match u.health.as_ref().and_then(|h| h.log_dir) {
            Some(at) => Some(
                Some(named(at)?)
                    .filter(|fd| is_dir(fd))
                    .ok_or((
                        error::INVALID_ARGUMENT,
                        "the health log directory is not a directory".to_string(),
                    ))?
                    .try_clone()
                    .map_err(|e| (error::FAILED, format!("health log directory: {e}")))?,
            ),
            None => None,
        };
        if let Some(fd) = resources {
            // (one made and not started has its cgroup already; a monitor
            // that only holds namespaces made none)
            let created =
                self.state == RunState::Created && self.init.is_some() && self.exited.is_none();
            if !(self.running() || created) {
                return Err((error::NOT_RUNNING, "the container is not running".into()));
            }
            let path = format!("/proc/{}/fd/{}", std::process::id(), fd.as_raw_fd());
            let id = self.cfg.id.clone();
            match run_runtime(&self.cfg, &["update", "--resources", &path, &id]) {
                Ok((true, _)) => {}
                Ok((false, text)) => return Err((error::INVALID_ARGUMENT, text)),
                Err(e) => return Err((error::FAILED, format!("update: {e}"))),
            }
        }
        if let Some(r) = u.restart {
            self.cfg.restart.policy = r.policy;
        }
        if let Some(plan) = u.plan {
            self.plan = plan;
        }
        if let Some(h) = u.health {
            self.cfg.health = h.check;
            self.health_log_dir = log_dir;
            // the checks begin again with the new configuration
            self.tracker = None;
            self.health_next = None;
            let running = self.running();
            if let Some(h) = self
                .cfg
                .health
                .as_ref()
                .filter(|h| running && h.command().is_some())
            {
                let tracker = Tracker::for_config(h, logfmt::now_ns());
                let first = match &h.startup {
                    Some(s) if tracker.in_startup() => Some(s.interval()),
                    _ => h.interval(),
                };
                self.tracker = Some(tracker);
                self.health_next = after_interval(first);
            }
        }
        Ok(())
    }
}
