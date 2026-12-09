// SPDX-License-Identifier: Apache-2.0
//! The leases of the pauses that end by themselves.

use super::*;

/// The pauses of containers that the engine ends if their client does not:
/// a client that froze containers for a cut and died before it thawed them.
#[derive(Default)]
pub(super) struct PauseLeases {
    next: std::sync::atomic::AtomicU64,
    pub(super) armed:
        std::sync::Mutex<std::collections::HashMap<String, (u64, tokio::task::AbortHandle)>>,
}

impl PauseLeases {
    /// Run `end` after `after`, unless the lease of `name` was cancelled or
    /// replaced by then.  With `replace` false a lease of `name` armed
    /// already is kept, and `end` dropped (what this engine armed is as
    /// recent as what the database had when it was read, or more).
    pub(super) fn arm(
        self: &Arc<Self>,
        name: &str,
        after: std::time::Duration,
        replace: bool,
        end: impl Future<Output = ()> + Send + 'static,
    ) {
        let mut armed = self.armed.locked();
        if !replace && armed.contains_key(name) {
            return;
        }
        let token = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (leases, key) = (self.clone(), name.to_string());
        let task = tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let mine = {
                let mut armed = leases.armed.locked();
                armed.get(&key).is_some_and(|(t, _)| *t == token) && armed.remove(&key).is_some()
            };
            if mine {
                end.await;
            }
        });
        if let Some((_, old)) = armed.insert(name.to_string(), (token, task.abort_handle())) {
            old.abort();
        }
    }

    /// The pause of `name` was ended by someone: no timer is left.
    pub(super) fn cancel(&self, name: &str) {
        if let Some((_, task)) = self.armed.locked().remove(name) {
            task.abort();
        }
    }

    /// End the pause of the container `id` after `after`, if its lease
    /// recorded in the database is still the one for `until`.  With
    /// `replace` false (the leases read from the database) a lease this
    /// engine armed for `id` is kept as it is.
    pub(super) fn arm_pause(
        self: &Arc<Self>,
        state: &Arc<AppState>,
        id: String,
        until: i64,
        after: std::time::Duration,
        replace: bool,
        busy: Option<activation::Busy>,
    ) {
        let state = state.clone();
        let name = id.clone();
        self.arm(&id, after, replace, async move {
            let _busy = busy;
            // (made before the first try: a change after it is not missed)
            let mut changes = state.db.watch_changes();
            loop {
                match podman::container_end_pause_lease(&state, &name, until).await {
                    // (the end waits for the pause lock: a commit or a
                    // checkpoint that holds it delays the resume)
                    Ok(podman::LeaseEnd::Resumed) => match now_ms().saturating_sub(until) {
                        late if late >= 1000 => warn!(
                            "The lease of the pause of {name} ended: resumed {late} ms after \
                             its deadline"
                        ),
                        _ => warn!("The lease of the pause of {name} ended: resumed"),
                    },
                    Ok(podman::LeaseEnd::Gone) => {
                        debug!("The pause of {name} was ended before its lease")
                    }
                    // The lease stays in the database: tried again once it
                    // changes (another write went through).
                    Ok(podman::LeaseEnd::Unrecorded(e)) => {
                        warn!(
                            "Cannot end the lease of the pause of {name} ({e}): tried again at \
                             the next change of the database"
                        );
                        if next_change(&mut changes).await {
                            continue;
                        }
                    }
                    Err(e) => debug!("The lease of the pause of {name} ended: {e:?}"),
                }
                return;
            }
        });
    }
}
