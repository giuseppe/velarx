// SPDX-License-Identifier: Apache-2.0
//! The sessions of `exec` and the attaching of clients, as the monitor
//! serves them: starting an exec, its output, its end, its timers.

use super::*;

impl Monitor {
    /// The commands of the exec clients that went away (a closed
    /// connection, but also one the monitor could not write to, such as a
    /// client that closed before the answer to its request) go on without
    /// them, as podman's do: their output is dropped, their status kept.
    pub(super) fn detach_abandoned_execs(&mut self) {
        for c in self
            .clients
            .iter()
            .filter(|c| c.gone && matches!(c.kind, Kind::Exec))
        {
            if let Some(e) = self.execs.iter_mut().find(|e| e.client == c.id) {
                e.detached = true;
            }
        }
    }

    /// The exec session of the client `id`.
    pub(super) fn exec_of(&mut self, id: u64) -> Option<&mut ExecSession> {
        let exec = self
            .clients
            .iter()
            .any(|c| c.id == id && matches!(c.kind, Kind::Exec));
        if !exec {
            return None;
        }
        self.execs.iter_mut().find(|e| e.client == id)
    }

    /// Run a command in the container for the client `id`.
    pub(super) fn start_exec(&mut self, id: u64, req: ExecRequest) {
        let refuse = |m: &mut Monitor, name: &str, why: &str| {
            let t = now();
            if let Some(c) = m.client(id) {
                c.refuse(error_reply(name, why), t);
            }
        };
        if !self.running() {
            return refuse(self, error::NOT_RUNNING, "the container is not running");
        }
        if req.command.is_empty() {
            return refuse(self, error::INVALID_ARGUMENT, "no command to run");
        }
        let received = self
            .client(id)
            .map(|c| c.take_received())
            .unwrap_or_default();
        // (the holes are opened here: a client asks for no more of them than
        // the CLI passes on in all)
        if req.preserve_fds as usize > velarx_base::spawn::MAX_PRESERVED_FDS {
            return refuse(
                self,
                error::INVALID_ARGUMENT,
                &format!(
                    "at most {} descriptors can be passed to the command, not {}",
                    velarx_base::spawn::MAX_PRESERVED_FDS,
                    req.preserve_fds
                ),
            );
        }
        let mut holes = req.preserve_holes.clone();
        holes.sort_unstable();
        holes.dedup();
        if received.len() + holes.len() != req.preserve_fds as usize
            || received.len() > velarx_wire::varlink::MAX_FDS
            || holes.len() != req.preserve_holes.len()
            || holes.iter().any(|h| *h >= req.preserve_fds)
        {
            return refuse(
                self,
                error::INVALID_ARGUMENT,
                &format!(
                    "the call says {} descriptors for the command ({} holes) and carries {}",
                    req.preserve_fds,
                    req.preserve_holes.len(),
                    received.len()
                ),
            );
        }
        // (a /dev/null in each hole: the command's descriptors keep their
        // numbers)
        let mut received = received.into_iter();
        let mut preserved = Vec::with_capacity(req.preserve_fds as usize);
        for slot in 0..req.preserve_fds {
            if holes.binary_search(&slot).is_err() {
                preserved.extend(received.next());
                continue;
            }
            match std::fs::File::open("/dev/null") {
                Ok(f) => preserved.push(OwnedFd::from(f)),
                Err(e) => return refuse(self, error::FAILED, &format!("/dev/null: {e}")),
            }
        }
        // (without a terminal the input is the command's own pipe, passed on)
        let pipes = match Pipes::new(req.stdin && req.tty, true, !req.tty) {
            Ok(p) => p,
            Err(e) => return refuse(self, error::FAILED, &format!("pipes: {e}")),
        };
        self.exec_seq += 1;
        let seq = self.exec_seq;
        match ExecSession::spawn(
            &self.cfg,
            self.run_process.as_ref(),
            &self.dir_path,
            seq,
            id,
            &req,
            preserved,
        ) {
            Ok(mut session) => {
                session.notify_start = req.notify_start;
                let mut pipes = pipes;
                if let Some(fd) = session.take_stdin_pipe() {
                    pipes.pass_first(fd);
                }
                let [stdin, stdout, stderr] = pipes.positions;
                let reply = encode_reply(
                    &ExecReply {
                        stdin,
                        stdout,
                        stderr,
                        ..ExecReply::default()
                    },
                    true,
                );
                let t = now();
                if let Some(c) = self.client(id) {
                    c.kind = Kind::Exec;
                    c.stream = true;
                    c.set_pipes(pipes.out, pipes.err, pipes.input);
                    c.reply_with(reply, pipes.theirs, t);
                }
                self.execs.push(session);
            }
            // (the runtime was not started: what is missing here is its
            // binary, the bundle or the user, never the command, which the
            // runtime looks up and reports with its exit)
            Err(e) => refuse(
                self,
                error::NOT_STARTED,
                &format!("cannot run the command: {e}"),
            ),
        }
    }

    pub(super) fn exec_output(&mut self, id: u64, which: Which) {
        let Some(e) = self.execs.iter_mut().find(|e| e.client == id) else {
            return;
        };
        if let Some((stderr, data)) = e.read(which) {
            if let Some(buf) = e.capture.as_mut() {
                let room = HEALTH_OUTPUT.saturating_sub(buf.len());
                buf.extend_from_slice(&data[..data.len().min(room)]);
                return;
            }
            let data = if stderr {
                match e.pass_stderr(data) {
                    Some(d) => d,
                    None => return,
                }
            } else {
                data
            };
            let stream = if stderr {
                Stream::Stderr
            } else {
                Stream::Stdout
            };
            let t = now();
            if let Some(c) = self.clients.iter_mut().find(|c| c.id == id) {
                c.send_data(stream, &data, MAX_CLIENT_QUEUE, t);
            }
        }
    }

    pub(super) fn exec_child_exited(&mut self, id: u64) {
        let drain = Duration::from_millis(self.cfg.drain_ms.min(2000));
        if let Some(e) = self.execs.iter_mut().find(|e| e.client == id) {
            e.reap(drain);
        }
    }

    /// Deadlines of the exec sessions, and the end of those that are done.
    pub(super) fn exec_tick(&mut self, t: Instant) {
        let mut started = Vec::new();
        for e in &mut self.execs {
            if e.take_started() {
                started.push((e.client, e.notify_start, e.take_held_stderr()));
            }
        }
        for (id, notify, held) in started {
            if let Some(c) = self.clients.iter_mut().find(|c| c.id == id) {
                if notify {
                    c.reply(
                        encode_reply(
                            &ExecReply {
                                phase: SessionPhase::Started,
                                ..ExecReply::default()
                            },
                            true,
                        ),
                        t,
                    );
                }
                if !held.is_empty() {
                    c.send_data(Stream::Stderr, &held, MAX_CLIENT_QUEUE, t);
                }
            }
        }
        for e in &mut self.execs {
            e.kill_runtime_if_late(t);
            if e.status().is_none() && e.deadline.is_some_and(|d| t >= d) {
                e.deadline = None;
                e.kill_group(Reason::TimedOut);
            }
        }
        let mut done = Vec::new();
        for (i, e) in self.execs.iter().enumerate() {
            if e.drained() {
                done.push(i);
            }
        }
        for i in done.into_iter().rev() {
            let mut e = self.execs.remove(i);
            if self
                .health_run
                .as_ref()
                .is_some_and(|r| r.session == e.client)
            {
                self.health_done(&e);
                continue;
            }
            let said = e.final_stderr();
            let lost = e.status_lost().map(|why| {
                error_reply(
                    error::FAILED,
                    format!("the exit status of the command is unknown: {why}"),
                )
            });
            let exit = ExecExit {
                code: e.exit_code().unwrap_or(255),
                reason: match e.reason() {
                    Reason::Exited => ExecReason::Exited,
                    Reason::TimedOut => ExecReason::TimedOut,
                    Reason::Cancelled => ExecReason::Cancelled,
                },
                started: e.command_started(),
            };
            if let Some(c) = self.clients.iter_mut().find(|c| c.id == e.client) {
                if !said.is_empty() {
                    c.send_data(Stream::Stderr, &said, MAX_CLIENT_QUEUE, t);
                }
                c.finish(
                    lost.unwrap_or_else(|| {
                        encode_reply(
                            &ExecReply {
                                phase: SessionPhase::Ended,
                                exit: Some(exit),
                                output_dropped: c.output_dropped,
                                ..ExecReply::default()
                            },
                            false,
                        )
                    }),
                    t,
                );
            }
        }
    }

    pub(super) fn resize(&mut self, rows: u16, cols: u16) {
        if let Some(pty) = &self.pty {
            let ws = rustix::termios::Winsize {
                ws_row: rows.min(1000),
                ws_col: cols.min(1000),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let _ = rustix::termios::tcsetwinsize(pty, ws);
        }
    }

    pub(super) fn attach(&mut self, id: u64, a: Attach) {
        let t = now();
        if let Some(code) = self.exit.as_ref().map(|e| e.code) {
            // Too late for the output: only the status, once it is recorded
            // (the engine that gets it finds the container as it ended).
            if !self.settler.exit_done(t) {
                if let Some(c) = self.client(id) {
                    c.kind = Kind::Attach(a);
                    c.stream = true;
                }
                return;
            }
            if let Some(c) = self.client(id) {
                c.kind = Kind::Attach(a);
                c.finish(
                    encode_reply(
                        &AttachReply {
                            phase: SessionPhase::Ended,
                            exit: Some(code),
                            ..AttachReply::default()
                        },
                        false,
                    ),
                    t,
                );
            }
            return;
        }
        let tty = self.cfg.tty;
        let pipes = match Pipes::new(a.stdin, a.stdout, a.stderr && !tty) {
            Ok(p) => p,
            Err(e) => {
                let start = a.start;
                if let Some(c) = self.client(id) {
                    c.refuse(error_reply(error::FAILED, format!("pipes: {e}")), t);
                }
                // The client that was to start the container is gone: no
                // other attach will come for it, and the engine has taken
                // the container for started.
                if start {
                    self.start_pending();
                }
                return;
            }
        };
        let start = a.start;
        let [stdin, stdout, stderr] = pipes.positions;
        let reply = encode_reply(
            &AttachReply {
                phase: SessionPhase::Streams,
                stdin,
                stdout,
                stderr,
                exit: None,
                output_dropped: false,
            },
            true,
        );
        if let Some(c) = self.client(id) {
            c.kind = Kind::Attach(a);
            c.stream = true;
            c.set_pipes(pipes.out, pipes.err, pipes.input);
            c.reply_with(reply, pipes.theirs, t);
        }
        if start {
            self.start_pending();
        }
    }

    /// Start the container that waited for its client, if one waits.
    pub(super) fn start_pending(&mut self) {
        if self.pending_start.is_some() {
            if let Err(e) = self.start() {
                self.abort_start(&e.to_string());
            }
        }
    }
}
