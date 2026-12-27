// SPDX-License-Identifier: Apache-2.0
//! The end of the container: the exit of its init, the restart policy,
//! the answer to the callers that wait for the exit or the removal, and
//! the cleanup of what the monitor holds.

use super::*;

impl Monitor {
    /// `Remove`: the container goes with its exit, now.  The answer comes
    /// once it is removed, or the removal failed.
    pub(super) fn remove_call(&mut self, id: u64, p: iface::RemoveParams) -> Option<Vec<u8>> {
        self.removal(Some(id), p)
    }

    /// The build the container is a step of ended: it is killed and
    /// removed, as one asks with force (`buildhold`).
    pub(super) fn build_gone(&mut self) {
        self.build_hold = None;
        diag("the build of the container ended: it is removed");
        let force = iface::RemoveParams {
            force: true,
            volumes: true,
            timeout_ms: Some(0),
        };
        // (refused, or removed already: nobody waits for the answer)
        let _ = self.removal(None, force);
    }

    /// The removal `p`; `waiter`: the client that waits for its answer.
    fn removal(&mut self, waiter: Option<u64>, p: iface::RemoveParams) -> Option<Vec<u8>> {
        match velarx_monitor_core::remove_verdict(
            self.settler.plan_absent(),
            phase(self.run_state()),
            p.force,
        ) {
            Removal::Refused => {
                return Some(error_reply(
                    error::INVALID_STATE,
                    "the monitor does not remove the container",
                ));
            }
            Removal::AlreadyRemoved => {
                return Some(encode_reply(
                    &StatusReply {
                        status: self.status(),
                    },
                    false,
                ))
            }
            Removal::Wait => {
                self.remove_waiters.extend(waiter);
                return None;
            }
            Removal::RemoveCreated => {
                // (never started: its network, then its files and rows)
                self.plan = proto::ExitPlan {
                    remove: true,
                    volumes: p.volumes,
                };
                self.removing_created = true;
                self.settler.start_exit(None, true, p.volumes);
                self.remove_waiters.extend(waiter);
                return None;
            }
            Removal::NeedsForce => {
                return Some(error_reply(
                    error::INVALID_STATE,
                    "the container is running: stop it first, or remove it with force",
                ));
            }
            Removal::Remove => {}
        }
        self.plan = proto::ExitPlan {
            remove: true,
            volumes: p.volumes,
        };
        self.remove_waiters.extend(waiter);
        if self.exit.is_some() {
            // (exited: the exit job, or the removal, goes on with the plan)
            self.settler.request_removal(p.volumes);
        } else {
            // (also between the exit of the init and the end of its output:
            // the restart policy would start it again, and the removal wait
            // for ever)
            let timeout = Duration::from_millis(p.timeout_ms.unwrap_or(0));
            self.stop(self.cfg.stop_signal, timeout, true);
        }
        None
    }

    pub(super) fn handle_init_exit(&mut self) {
        let Some(init) = &self.init else {
            return;
        };
        let code = match velarx_sys::pidfd::reap(&init.pidfd) {
            Ok(Some(c)) => c,
            Ok(None) => return,
            Err(e) => {
                diag(&format!("wait: {e}"));
                255
            }
        };
        if self.exited.is_some() {
            return;
        }
        self.check_oom();
        self.oom_watch = None;
        self.run_deadline = None;
        self.exited = Some(Exited {
            code,
            drain_until: Some(after(Duration::from_millis(self.cfg.drain_ms))),
        });
        CONTAINER_PIDFD.store(-1, Ordering::Relaxed);
        // Nothing reads the input any more.
        self.stdin_w = None;
        self.stdin_buf.clear();
    }

    /// What the container exited with.
    fn exit_info(&self) -> ExitInfo {
        ExitInfo {
            // (CRIU killed it: a checkpoint is no failure; podman's: the end
            // of --timeout is no exit of the container, -1, a run's 255)
            code: velarx_monitor_core::exit_code(
                self.checkpointed,
                self.timed_out,
                self.exited.map(|e| e.code),
            ),
            finished_ns: logfmt::now_ns(),
            oom: self.oom,
            health_restart: self.health_restart,
            stop_requested: self.stop_requested,
            timed_out: self.timed_out,
            checkpointed: self.checkpointed,
            started_ns: self.started_ns,
            remove: self.plan.remove,
            volumes: self.plan.volumes,
        }
    }

    /// The container exited and its output is read: start it again later if
    /// its restart policy says so.
    pub(super) fn schedule_restart(&mut self) -> bool {
        let info = self.exit_info();
        if let Some(t) = self.started_at {
            self.restarts.ended(t.elapsed());
        }
        if !super::super::restart::should_restart(&self.cfg.restart, &info, self.restarts.total) {
            return false;
        }
        if let Err(e) = self.logger.finish(false) {
            diag(&format!("finish the log: {e}"));
        }
        self.answer_health_waiters();
        // A check of the run that ended does not count for the next one.
        if let Some(run) = self.health_run.take() {
            if let Some(e) = self.execs.iter_mut().find(|e| e.client == run.session) {
                e.kill_group(Reason::Cancelled);
            }
        }
        self.health_next = None;
        self.stop_kill_at = None;
        self.out_r = None;
        self.err_r = None;
        self.pty = None;
        // (the output is read: its deadline, past, would wake the loop for
        // as long as the restart waits)
        if let Some(e) = &mut self.exited {
            e.drain_until = None;
        }
        let delay = self.restarts.count();
        diag(&format!(
            "the container exited with {}: restart {} in {delay:?}",
            info.code, self.restarts.total
        ));
        self.restart = Some(PendingRestart {
            exit: info.clone(),
            at: after(delay),
        });
        self.state = RunState::Exited;
        self.broadcast_event(&Event::Restarting {
            exit: info.clone(),
            restart_count: self.restarts.total,
        });
        // The clients attached to this run are told it is over, as when the
        // monitor ends.
        self.finish_attached(info.code);
        true
    }

    /// Start the container again: a new container of the runtime in the
    /// same bundle, in the namespaces of the first run.
    pub(super) fn restart_now(&mut self) {
        let Some(PendingRestart { exit: last, .. }) = self.restart.take() else {
            return;
        };
        let _ = runtime_delete(&self.cfg);
        CONTAINER_PIDFD.store(-1, Ordering::Relaxed);
        self.init = None;
        self.exited = None;
        self.paused = false;
        self.pause_holder = None;
        self.thaw_again = None;
        self.health_due = false;
        self.oom = false;
        self.oom_watch = None;
        self.timed_out = false;
        self.health_restart = false;
        self.stdin_close = false;
        self.stdin_buf.clear();
        self.state = RunState::Created;
        self.restarted = true;
        let result = self.create().and_then(|()| self.start());
        if let Err(e) = result {
            diag(&format!("restart failed: {e}"));
            self.kill_init();
            // The run that ended is the last one.
            self.restarted = false;
            self.exited = Some(Exited {
                code: last.code,
                drain_until: None,
            });
            self.oom = last.oom;
            self.timed_out = last.timed_out;
            self.finalize();
        }
    }

    /// A stop while a restart waits: the run that ended is the last one.
    pub(super) fn cancel_restart(&mut self) {
        if self.restart.take().is_some() {
            self.finalize();
        }
    }

    /// The container exited and its output is read: record the exit.
    pub(super) fn finalize(&mut self) {
        velarx_base::trace::point("monitor exited");
        self.notifier = None;
        self.answer_health_waiters();
        if let Err(e) = self.logger.finish(true) {
            diag(&format!("finish the log: {e}"));
        }
        self.out_r = None;
        self.err_r = None;
        self.pty = None;
        // (the containers that joined its `/dev/shm` keep it)
        self.shm = None;
        if let Some(e) = &mut self.exited {
            e.drain_until = None;
        }
        let info = self.exit_info();
        self.write_exit_file(&info);
        self.exit = Some(info.clone());
        self.state = RunState::Exited;
        self.broadcast_event(&Event::Exited(info.clone()));
        self.settler
            .start_exit(Some(info.clone()), info.remove, info.volumes);
    }

    /// The clients know: forget the container in the runtime and stop.
    pub(super) fn end(&mut self) {
        self.delete_in_runtime();
        self.done = true;
    }

    /// The very end: the monitor is the last process in the cgroups of its
    /// container; it leaves them and removes them.
    pub(super) fn leave_cgroups(&self) {
        let Some(plan) = self.settler.plan() else {
            return;
        };
        if let Some(cgroup) = &plan.cgroup {
            if let Err(e) = crate::settle::cgroup::leave_and_remove(cgroup, &plan.start_lock) {
                diag(&format!("cannot remove the cgroups: {e}"));
            }
        }
    }

    /// Forget the container in the runtime (its poststop hooks run), once.
    pub(super) fn delete_in_runtime(&mut self) {
        if std::mem::replace(&mut self.runtime_deleted, true) {
            return;
        }
        let id = self.cfg.id.clone();
        let deleted = runtime_delete(&self.cfg);
        // (the groups of resctrl that the engine made for it)
        crate::resctrl::remove_groups_of(&id);
        if deleted {
            let _ = rustix::fs::openat(
                &self.dir,
                proto::RUNTIME_DELETED_FILE,
                OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            );
        }
    }

    pub(super) fn tell_clients_exit(&mut self) {
        let Some(settled) = self.settler.settled() else {
            return;
        };
        if self.settled_told.as_ref() != Some(&settled) {
            if settled.removed {
                self.state = RunState::Removed;
            }
            self.settled_told = Some(settled.clone());
            self.broadcast_event(&Event::Settled(settled));
        }
        if let Some(code) = self.exit.as_ref().map(|e| e.code) {
            self.finish_attached(code);
        }
        self.answer_exit_waiters();
        self.answer_remove_waiters();
    }

    /// Answer the clients of `Remove`: the container is removed, or why not.
    fn answer_remove_waiters(&mut self) {
        let Some(settled) = self.settled_told.clone() else {
            return;
        };
        let reply = match &settled.failure {
            Some(f) if !settled.removed => error_reply(error::FAILED, f.reason.clone()),
            _ => encode_reply(
                &StatusReply {
                    status: self.status(),
                },
                false,
            ),
        };
        let t = now();
        for id in std::mem::take(&mut self.remove_waiters) {
            if let Some(c) = self.client(id) {
                c.reply(reply.clone(), t);
            }
        }
    }

    /// Answer the clients of `Stop` and `Wait` if the container exited for
    /// good and its exit is recorded.
    pub(super) fn answer_exit_waiters(&mut self) {
        if self.exit.is_none() || !self.settler.exit_done(now()) {
            return;
        }
        let status = self.core_status();
        let stop = encode_reply(
            &StopReply {
                status: status.clone(),
                killed: self.killed,
            },
            false,
        );
        let wait = encode_reply(&CoreStatusReply { status }, false);
        let t = now();
        for id in std::mem::take(&mut self.stop_waiters) {
            if let Some(c) = self.client(id) {
                c.reply(stop.clone(), t);
            }
        }
        for id in std::mem::take(&mut self.wait_waiters) {
            if let Some(c) = self.client(id) {
                c.reply(wait.clone(), t);
            }
        }
    }

    /// The last reply of every attach session: the run ended with `code`.
    fn finish_attached(&mut self, code: i32) {
        let bytes = encode_reply(
            &AttachReply {
                phase: SessionPhase::Ended,
                exit: Some(code),
                ..AttachReply::default()
            },
            false,
        );
        let dropped = encode_reply(
            &AttachReply {
                phase: SessionPhase::Ended,
                exit: Some(code),
                output_dropped: true,
                ..AttachReply::default()
            },
            false,
        );
        let t = now();
        for c in &mut self.clients {
            if matches!(c.kind, Kind::Attach(_)) {
                let last = if c.output_dropped { &dropped } else { &bytes };
                c.finish(last.clone(), t);
            }
        }
    }

    fn write_exit_file(&self, info: &ExitInfo) {
        let Ok(data) = serde_json::to_vec(info) else {
            return;
        };
        let tmp = format!("{}.tmp", proto::EXIT_FILE);
        let result = (|| -> io::Result<()> {
            let fd = rustix::fs::openat(
                &self.dir,
                &tmp,
                OFlags::WRONLY
                    | OFlags::CREATE
                    | OFlags::TRUNC
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )?;
            let mut f = File::from(fd);
            f.write_all(&data)?;
            rustix::fs::renameat(&self.dir, &tmp, &self.dir, proto::EXIT_FILE)
                .map_err(io::Error::from)
        })();
        if let Err(e) = result {
            diag(&format!("write the exit file: {e}"));
        }
    }

    /// Unmount what this monitor mounted for the container: the bind for
    /// the runtime, then the root file system and the images.
    pub(super) fn release_mounts(&mut self) {
        self.public_root = None;
        self.rootfs = None;
    }

    pub(super) fn cleanup_files(&mut self) {
        let gone = |what: &str, r: io::Result<()>| {
            // (not there: what was to go has gone)
            if let Err(e) = r {
                if e.kind() != io::ErrorKind::NotFound {
                    diag(&format!("cannot remove {what}: {e}"));
                }
            }
        };
        if self.notify_sock.is_some() {
            gone(
                proto::NOTIFY_DIR,
                velarx_base::tree::remove_dir_all(self.dir_path.join(proto::NOTIFY_DIR)),
            );
        }
        for name in [proto::SOCKET, proto::PID_FILE, RESTART_SPEC] {
            gone(
                name,
                rustix::fs::unlinkat(&self.dir, name, rustix::fs::AtFlags::empty())
                    .map_err(io::Error::from),
            );
        }
        gone(
            RESTART_BUNDLE,
            velarx_base::tree::remove_dir_all(self.dir_path.join(RESTART_BUNDLE)),
        );
    }
}
