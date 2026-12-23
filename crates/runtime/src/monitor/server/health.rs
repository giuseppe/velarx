// SPDX-License-Identifier: Apache-2.0
//! The health check of the container: running it, recording its result,
//! the action when it fails and the callers that wait for the status.

use super::*;

impl Monitor {
    /// Run the health check command in the container.
    pub(super) fn start_health_check(&mut self) {
        let Some(cfg) = &self.cfg.health else {
            return;
        };
        // The startup check while the container starts, then the regular one.
        let startup = self
            .tracker
            .as_ref()
            .filter(|t| t.in_startup())
            .and(cfg.startup.as_ref());
        let (command, timeout) = match startup {
            Some(s) => (s.command(), Some(s.timeout())),
            None => (cfg.command(), cfg.timeout()),
        };
        let interval = cfg.interval();
        let Some(command) = command else {
            return;
        };
        if self.paused {
            self.health_due = true;
            return;
        }
        if self.health_run.is_some() || !self.running() {
            return;
        }
        self.exec_seq += 1;
        let id = self.next_id;
        self.next_id += 1;
        let req = ExecRequest {
            command,
            // none: the check runs until it ends
            timeout_ms: timeout.map(|t| t.as_millis().max(1) as u64),
            ..Default::default()
        };
        let started_ns = logfmt::now_ns();
        match ExecSession::spawn(
            &self.cfg,
            self.run_process.as_ref(),
            &self.dir_path,
            self.exec_seq,
            id,
            &req,
            Vec::new(),
        ) {
            Ok(mut session) => {
                session.capture = Some(Vec::new());
                self.health_run = Some(HealthRun {
                    session: id,
                    started_ns,
                });
                self.execs.push(session);
            }
            Err(e) => {
                diag(&format!("health check: {e}"));
                self.health_next = after_interval(interval);
                self.answer_health_waiters();
            }
        }
    }

    /// The result of a health check.
    pub(super) fn health_done(&mut self, session: &ExecSession) {
        let Some(run) = self.health_run.take() else {
            return;
        };
        let (Some(cfg), Some(tracker)) = (self.cfg.health.as_ref(), self.tracker.as_mut()) else {
            return;
        };
        let timed_out = session.reason() == Reason::TimedOut;
        let output =
            String::from_utf8_lossy(session.capture.as_deref().unwrap_or(&[])).into_owned();
        let result = proto::HealthResult {
            start_ns: run.started_ns,
            end_ns: logfmt::now_ns(),
            exit_code: if timed_out || session.status_lost().is_some() {
                1
            } else {
                i64::from(session.exit_code().unwrap_or(1))
            },
            output: if timed_out {
                "healthcheck timed out".into()
            } else if let Some(why) = session.status_lost() {
                format!("the exit status of the command is unknown: {why}")
            } else {
                output
            },
        };
        if tracker.in_startup() {
            let outcome = tracker.record_startup(cfg, result);
            let health = tracker.health.clone();
            let interval = cfg
                .startup
                .as_ref()
                .map(|s| s.interval())
                .or_else(|| cfg.interval());
            self.write_health_log(cfg, &health);
            self.broadcast_event(&Event::Health(health));
            if self.running() {
                match outcome {
                    StartupOutcome::Again => {
                        self.health_next = after_interval(interval);
                    }
                    StartupOutcome::Passed => self.health_next = Some(now()),
                    StartupOutcome::Restart => {
                        diag("the startup check failed too often");
                        self.health_failed(OnFailure::Restart);
                    }
                }
            }
            self.answer_health_waiters();
            return;
        }
        // (a check that failed as the container stops says nothing of its
        // health, as podman's: one that passed is a pass)
        let stopped = result.exit_code != 0
            && (self.stop_requested || self.asked_to_stop || self.exited.is_some());
        let changed = if stopped {
            tracker.record_stopped(cfg, result)
        } else {
            tracker.record(cfg, result)
        };
        let became_unhealthy = changed && tracker.health.status == proto::HealthStatus::Unhealthy;
        let became_healthy = changed && tracker.health.status == proto::HealthStatus::Healthy;
        let health = tracker.health.clone();
        let (interval, on_failure) = (cfg.interval(), cfg.on_failure);
        self.write_health_log(cfg, &health);
        self.broadcast_event(&Event::Health(health));
        if became_healthy && self.cfg.sdnotify == SdNotify::Healthy && !self.ready_sent {
            self.ready_sent = true;
            self.extend_next = None;
            self.notify_service_manager(&format!("READY=1\n{}", self.main_pid_line()));
        }
        let mut acting = false;
        if self.running() {
            self.health_next = after_interval(interval);
            if became_unhealthy {
                self.health_failed(on_failure);
                // (the one that asked for the check is told once the action
                // is done: the container is gone, or started again)
                acting = !matches!(on_failure, OnFailure::None);
            }
        }
        if !acting {
            self.answer_health_waiters();
        }
    }

    /// With a directory as the destination of the health log, the results
    /// in `<id>-healthcheck.log` of it too (podman's file), replaced whole.
    fn write_health_log(&self, cfg: &velarx_proto::health::Healthcheck, health: &proto::Health) {
        let (true, Some(dir)) = (cfg.log_dir().is_some(), &self.health_log_dir) else {
            return;
        };
        let name = format!("{}-healthcheck.log", self.cfg.id);
        let result = serde_json::to_vec(health)
            .map_err(io::Error::other)
            .and_then(|data| write_whole_at(dir, &name, &data, 0o600));
        if let Err(e) = result {
            diag(&format!("health log {name}: {e}"));
        }
    }

    pub(super) fn answer_health_waiters(&mut self) {
        let reply = self.health_reply();
        let t = now();
        for id in std::mem::take(&mut self.health_waiters) {
            if let Some(c) = self.client(id) {
                c.reply(reply.clone(), t);
            }
        }
    }

    /// What a container that became unhealthy gets.
    fn health_failed(&mut self, action: OnFailure) {
        diag(&format!("the container is unhealthy: {action:?}"));
        match action {
            OnFailure::None => {}
            OnFailure::Kill => self.kill_init(),
            OnFailure::Restart => {
                self.health_restart = true;
                self.kill_init();
            }
            OnFailure::Stop => self.stop(
                self.cfg.stop_signal,
                Duration::from_secs(self.cfg.stop_timeout_secs),
                false,
            ),
        }
    }

    fn health_reply(&self) -> Vec<u8> {
        match &self.tracker {
            Some(t) => encode_reply(
                &HealthReply {
                    health: t.health.clone(),
                },
                false,
            ),
            None => error_reply(error::NO_HEALTH_CHECK, "the container has no health check"),
        }
    }
}
