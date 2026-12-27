// SPDX-License-Identifier: Apache-2.0
//! The pause of a container and its lease: a pause that ends by itself at
//! a deadline unless somebody unpaused the container before.  The deadline
//! is in the database (`container_ext`), so every process that pauses or
//! unpauses cancels it, and the engine that restarts arms it again.
use super::*;

/// The lock of the pauses of a container, until it is dropped.
pub struct PauseLock {
    _file: velarx_sys::flock::Held,
}

impl ContainerService {
    /// Serialise what pauses or unpauses the container `id`, in every
    /// process (the engine and the commands): a lease is recorded, or
    /// ended, in the same step as the pause it belongs to.  A lock file next
    /// to the one of the start, taken with `flock`.
    pub async fn pause_lock(&self, id: &str) -> ContainerResult<PauseLock> {
        let _file = self.mon_lock(self.pause_lock_file(id), id).await?;
        Ok(PauseLock { _file })
    }

    /// Wait for the commit that holds the container `id` paused, if one
    /// does: it has the lock of the pauses until it ends, in whatever
    /// process it runs (the lock goes with a process that is killed).  A
    /// container that somebody paused stays paused, and is no wait.  The
    /// caller reads the state again before it drops what it gets (none: the
    /// container was not paused): the next commit waits for that.
    ///
    /// Nothing else is held for the wait but, by a stop, the lock of the
    /// restarts, which no commit takes; the lock of a start is never held
    /// here.
    pub async fn wait_commit_pause(
        self: &Arc<Self>,
        id: &str,
    ) -> ContainerResult<Option<PauseLock>> {
        let paused = self
            .monitor_status(id)
            .await
            .is_some_and(|s| s.state == RunState::Paused);
        if !paused {
            return Ok(None);
        }
        let lock = self.pause_lock(id).await?;
        // (a look at the container while it was frozen recorded it so)
        match self.inspect(id).await {
            Ok(_) | Err(ContainerError::Database(velarx_types::DbError::NotFound(_))) => {}
            Err(e) => return Err(e),
        }
        Ok(Some(lock))
    }

    /// The file of the lock of the pauses of a container.
    pub(in crate::services) fn pause_lock_file(&self, id: &str) -> PathBuf {
        self.mon_lock_file(id, "pause")
    }

    /// When (milliseconds since the epoch) the pause of the container is
    /// ended by the engine, if it has a lease.
    pub async fn pause_lease(&self, id: &str) -> ContainerResult<Option<i64>> {
        Ok(self.db.pause_lease(id).await?)
    }

    /// Record the lease of the pause of the container, or with `None` end
    /// it.  Call it with the lock of [`ContainerService::pause_lock`].
    pub async fn set_pause_lease(&self, id: &str, until: Option<i64>) -> ContainerResult<()> {
        Ok(self.db.set_pause_lease(id, until).await?)
    }

    /// The containers that have a lease, and when it ends.
    pub async fn pause_leases(&self) -> ContainerResult<Vec<(String, i64)>> {
        Ok(self.db.pause_leases().await?)
    }
}
