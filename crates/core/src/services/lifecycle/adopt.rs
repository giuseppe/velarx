// SPDX-License-Identifier: Apache-2.0
use super::*;
use velarx_db::RecordState;
use velarx_lock_core::start::{adopt_verdict, Adopt, Row};

impl ContainerService {
    /// What happens to the containers.
    pub fn subscribe_notices(&self) -> tokio::sync::broadcast::Receiver<ContainerNotice> {
        self.lifecycle.notices.subscribe()
    }

    /// The service starts: observe the monitors that outlived the previous
    /// one, and look after the containers that ended without a word.
    pub async fn adopt_containers(self: &Arc<Self>) -> ContainerResult<()> {
        // (what waits for a lock is waited for once for all, as long as one
        // of them may be)
        let adopted = LATER
            .scope(Default::default(), async {
                let adopted = self.adopt_all().await;
                let deadline = tokio::time::Instant::now() + ADOPT_LOCK_WAIT;
                for task in LATER.with(|l| std::mem::take(&mut *l.borrow_mut())) {
                    let _ = tokio::time::timeout_at(deadline, task).await;
                }
                adopted
            })
            .await;
        // (the process ends: the store is closed, nothing is left to look
        // after, and what failed is not a fault)
        if self.db.is_closed() {
            return Ok(());
        }
        adopted
    }

    async fn adopt_all(self: &Arc<Self>) -> ContainerResult<()> {
        let containers = self.db.list_containers(true).await?;
        // (one container that cannot be looked after does not keep the
        // others from being adopted: its error is told, the first given back)
        let mut first = None;
        for container in containers {
            if let Err(e) = self.adopt_one(&container).await {
                warn!("Cannot look after container {}: {e}", container.id);
                first.get_or_insert(e);
            }
        }
        // What no record names (a bundle, logs, an anonymous volume) is
        // a leftover: after a crash of the machine the rows of the `--rm`
        // containers are gone, not their files.
        if let Err(e) = self.sweep_unowned().await {
            warn!("Cannot look for what no container record names: {e}");
            first.get_or_insert(e);
        }
        // A holder of the rootless network namespace that was killed leaves
        // its pasta, which no longer ends with it: with no container left
        // in the namespace they go now (published ports are freed).
        self.network.release_rootless_netns_if_unused().await;
        first.map_or(Ok(()), Err)
    }

    /// [`Self::adopt_containers`] of the container of `container`.
    async fn adopt_one(self: &Arc<Self>, container: &ContainerRecord) -> ContainerResult<()> {
        let dir = self.mon_dir(&container.id);
        match container.state {
            // (the sandbox of a pod is never run: it has no monitor)
            RecordState::Running
            | RecordState::Created
            | RecordState::Initialized
            | RecordState::Paused => self.adopt(container, &dir).await,
            _ => {
                // (a restore whose container ended before an engine saw it
                // leaves the monitor that kept its namespaces: it keeps a
                // sandbox no member runs in; one that may still run keeps
                // its row and its run directory, for a removal to find)
                self.try_end_holding_monitor(&container.id).await?;
                // (an `--rm` container whose removal was interrupted is
                // marked in its row: `finish_removals` did it when the
                // services were built)
                if !self.bundle_dir(&container.id).join("config.json").exists() {
                    // Not running: kept if it can be started again.
                    info!(
                        "Removing stopped container {} (its bundle is gone)",
                        container.id
                    );
                    // (under the lock of the start, as `rm`: its lock files
                    // go after the row)
                    let lock = self.start_lock(&container.id).await?;
                    match self.db.delete_container(&container.id).await {
                        Ok(()) | Err(velarx_types::DbError::NotFound(_)) => {}
                        Err(e) => return Err(e.into()),
                    }
                    self.remove_lock_files(&container.id, &lock).await?;
                    drop(lock);
                    let dirs = [dir, self.log_dir(&container.id)];
                    crate::off_thread(move || {
                        dirs.iter()
                            .try_for_each(|d| velarx_runtime::settle::remove::remove_tree(d))
                    })
                    .await?;
                    Ok(())
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Observe the monitor of a container when the service starts: what the
    /// previous service left unrecorded is recorded.
    pub(in crate::services) async fn adopt(
        self: &Arc<Self>,
        container: &ContainerRecord,
        dir: &Path,
    ) -> ContainerResult<()> {
        let subscribe_dir = dir.to_path_buf();
        let subscribed =
            tokio::task::spawn_blocking(move || client::subscribe(&subscribe_dir)).await;
        match subscribed {
            Ok(Ok((conn, status))) => {
                info!(
                    "Observing the monitor of container {} ({:?})",
                    container.id, status.state
                );
                match status.state {
                    // Created by `init`: it waits to be started.
                    RunState::Created if container.state == RecordState::Initialized => {}
                    RunState::Created => {
                        // Under the lock of the start: a starter that
                        // holds it has the container made and not started
                        // yet, and it is not ours to take.  What it did is
                        // read again once it is done.
                        // (a starter that failed may have removed it)
                        let _lock = self.start_lock_held(&container.id).await?;
                        let row = match self.db.get_container(&container.id).await {
                            Ok(now) if now.state == RecordState::Created => Row::Created,
                            Ok(_) => Row::Other,
                            Err(velarx_types::DbError::NotFound(_)) => Row::Absent,
                            Err(e) => return Err(e.into()),
                        };
                        velarx_lock_core::traced!(saw_start(|s| s.row = Some(row)));
                        let verdict = adopt_verdict(row);
                        if matches!(verdict, Adopt::Gone) {
                            return Ok(());
                        }
                        if matches!(verdict, Adopt::End) {
                            // Its starter went away before it started the
                            // container.  (a monitor that cannot be told
                            // stays as it is, its container too: the error
                            // says so)
                            let quit_dir = dir.to_path_buf();
                            crate::off_thread(move || client::quit(&quit_dir)).await?;
                            self.db
                                .update_container_state(
                                    &container.id,
                                    container.seen(),
                                    velarx_db::StateChange {
                                        exit_code: Some(255),
                                        ..velarx_db::StateChange::to(RecordState::Stopped)
                                    },
                                )
                                .await?;
                            velarx_lock_core::traced!(did_start(
                                velarx_lock_core::start::Op::EndMonitor
                            ));
                            return Ok(());
                        }
                    }
                    RunState::Running | RunState::Paused | RunState::Stopping => {
                        // The monitor may have failed
                        // while no service looked.
                        let restarts = status.restart_count;
                        let health = status
                            .health
                            .as_ref()
                            .and_then(|h| serde_json::to_string(h).ok());
                        self.update_ext(&container.id, move |e| {
                            if health.is_some() {
                                e.health = health;
                            }
                            e.restart_count = restarts;
                        })
                        .await?;
                        if container.state != RecordState::Running || container.pid != status.pid {
                            self.db
                                .update_container_state(
                                    &container.id,
                                    container.seen(),
                                    velarx_db::StateChange {
                                        pid: status.pid,
                                        started_at: status.started_ns.map(rfc3339),
                                        ..velarx_db::StateChange::to(RecordState::Running)
                                    },
                                )
                                .await?;
                        }
                        self.retire_holding_monitor_soon(container).await;
                    }
                    // (the monitor itself is on it)
                    RunState::Exited | RunState::Removing | RunState::Removed => {
                        // (one that ended while no engine looked leaves
                        // nothing for the monitor that kept its namespaces)
                        self.retire_holding_monitor_soon(container).await;
                    }
                }
                let (stream, rest) = conn.into_parts();
                match MonitorConn::new(stream, rest) {
                    Ok(events) => self.watch_monitor(container.id.clone(), events),
                    Err(e) => warn!("Cannot follow the monitor of {}: {}", container.id, e),
                }
            }
            Ok(Err(e))
                if matches!(
                    client::monitor_error(&e),
                    Some(client::MonitorError::Version { .. })
                ) =>
            {
                let pid_dir = dir.to_path_buf();
                match tokio::task::spawn_blocking(move || client::monitor_pidfd(&pid_dir)).await {
                    Ok(Ok(pidfd)) => {
                        self.follow_foreign(container.id.clone(), pidfd, e.to_string())
                    }
                    _ => self.monitor_lost(container).await?,
                }
            }
            _ if container.state == RecordState::Created => {
                // Never started.
                let svc = Arc::clone(self);
                let id = container.id.clone();
                soon_or_later(async move {
                    if let Err(e) = svc.end_unstaged_holder(&id).await {
                        warn!("Cannot end the monitor that keeps the namespaces for {id}: {e}");
                    }
                })
                .await;
            }
            _ => {
                // No monitor: it went away with the service, or after it.
                self.monitor_lost(container).await?;
                self.end_holding_monitor(&container.id).await;
            }
        }
        Ok(())
    }

    /// [`Self::retire_holding_monitor`] as [`soon_or_later`] runs it.
    async fn retire_holding_monitor_soon(self: &Arc<Self>, container: &ContainerRecord) {
        if !self
            .mon_dir(&container.id)
            .join(super::start::HOLD_DIR)
            .exists()
        {
            return;
        }
        let svc = Arc::clone(self);
        let container = container.clone();
        soon_or_later(async move { svc.retire_holding_monitor(&container).await }).await;
    }

    /// Observe the monitor of a running container: its events become
    /// notices of this process.  A monitor that does not answer is looked
    /// after as `reconcile` does.
    pub(in crate::services) async fn observe(
        self: &Arc<Self>,
        container: &ContainerRecord,
    ) -> ContainerResult<()> {
        let subscribe_dir = self.mon_dir(&container.id);
        let subscribed =
            tokio::task::spawn_blocking(move || client::subscribe(&subscribe_dir)).await;
        match subscribed {
            Ok(Ok((conn, _))) => {
                let (stream, rest) = conn.into_parts();
                match MonitorConn::new(stream, rest) {
                    Ok(events) => self.watch_monitor(container.id.clone(), events),
                    Err(e) => warn!("Cannot follow the monitor of {}: {}", container.id, e),
                }
            }
            _ => {
                self.reconcile(&container.id).await?;
            }
        }
        Ok(())
    }
}

/// How long the start of the engine waits for a lock a command holds (of a
/// sandbox, of the start of a container) to end a monitor that keeps
/// namespaces.
const ADOPT_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

tokio::task_local! {
    /// The tasks [`soon_or_later`] started in an adoption of the containers.
    static LATER: std::cell::RefCell<Vec<tokio::task::JoinHandle<()>>>;
}

/// Run `work`, which waits for such a lock: the start of the engine waits
/// [`ADOPT_LOCK_WAIT`] at most for all of them (in
/// [`ContainerService::adopt_containers`], else for this one), and what is
/// not done by then is done once the lock is free.
async fn soon_or_later(work: impl std::future::Future<Output = ()> + Send + 'static) {
    let mut task = Some(tokio::spawn(work));
    let _ = LATER.try_with(|l| l.borrow_mut().extend(task.take()));
    if let Some(task) = task {
        let _ = tokio::time::timeout(ADOPT_LOCK_WAIT, task).await;
    }
}
