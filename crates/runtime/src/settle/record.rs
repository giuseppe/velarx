// SPDX-License-Identifier: Apache-2.0
//! What the store and the events say while a container runs: health results,
//! the kernel's out of memory kills, the restarts of its policy.

use super::{rfc3339, SettlePlan};
use crate::container::ContainerConfig;
use std::io;
use std::sync::mpsc::{self, Receiver};
use velarx_db::sync::Access;
use velarx_db::{ContainerRecord, RecordState};
use velarx_proto::health::Health;
use velarx_types::{DbError, DbResult};
use velarx_wire::events::{container_event, died_event, log::EventLog, Event};
use velarx_wire::monitor::proto::ExitInfo;

/// The row of the container; none when it is removed.
pub(super) fn row(a: &impl Access, id: &str) -> DbResult<Option<ContainerRecord>> {
    let owned = id.to_string();
    match a.call(move |c| velarx_db::get_container(c, &owned)) {
        Ok(c) => Ok(Some(c)),
        Err(DbError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The image and labels an event of the container carries.
pub fn event_details(container: &ContainerRecord) -> (String, Vec<(String, String)>) {
    let Ok(cfg) = serde_json::from_str::<ContainerConfig>(&container.config) else {
        return (container.image_id.clone(), Vec::new());
    };
    let image = if cfg.image.is_empty() {
        container.image_id.clone()
    } else {
        cfg.image
    };
    let mut labels: Vec<(String, String)> = cfg.labels.into_iter().collect();
    labels.sort();
    (image, labels)
}

pub(super) fn update_ext(
    a: &impl Access,
    id: &str,
    f: impl FnOnce(&mut velarx_db::ContainerExt) + Send + 'static,
) -> DbResult<()> {
    let owned = id.to_string();
    a.call(move |c| velarx_db::container_ext::update_container_ext(c, &owned, f))
}

/// The event written to `log`; a failure is logged, never fatal.
pub(super) fn write_event(log: &EventLog, event: &Event) {
    if let Err(e) = log.write(event) {
        not_kept(event, &e);
    }
}

fn not_kept(event: &Event, e: &io::Error) {
    tracing::debug!(
        "Cannot keep the event {} {}: {e}",
        event.kind.word(),
        event.action
    );
}

/// The died event of an exit, written inside the transaction that records
/// it, and (with `cleanup`: the container ends for good and stays) the
/// `cleanup` that follows it.  What the journal cannot take at once comes
/// back on the receiver: the caller writes it ([`write_later`]) once the
/// transaction is committed, the store's write lock not waiting for it.
pub(super) fn announce_exit(
    log: &EventLog,
    container: &ContainerRecord,
    info: &ExitInfo,
    cleanup: bool,
) -> (velarx_db::Announce, Receiver<Event>) {
    let (image, labels) = event_details(container);
    let name = container.name.clone().unwrap_or_default();
    let event = died_event(
        &container.id,
        &name,
        &image,
        labels.clone(),
        info.code,
        info.timed_out,
        info.oom,
    );
    let cleaned = cleanup.then(|| {
        labels
            .into_iter()
            .fold(
                container_event(&container.id, &name, "cleanup"),
                |e, (k, v)| e.attr(&k, v),
            )
            .image(&image)
    });
    let log = log.clone();
    let events = std::iter::once(event).chain(cleaned).collect();
    announcing(events, move |event| log.write_now(event))
}

/// The announcement that keeps `events` with `now`, in their order, up to
/// the first that would have to wait: that one and those after it are sent.
fn announcing(
    events: Vec<Event>,
    now: impl Fn(&Event) -> io::Result<()> + Send + 'static,
) -> (velarx_db::Announce, Receiver<Event>) {
    let (later, rest) = mpsc::channel();
    let announce = Box::new(move || {
        let mut waits = false;
        for event in events {
            if !waits {
                match now(&event) {
                    Ok(()) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => waits = true,
                    Err(e) => {
                        not_kept(&event, &e);
                        continue;
                    }
                }
            }
            // (the receiver is the caller's, which outlives the transaction)
            let _ = later.send(event);
        }
    });
    (announce, rest)
}

/// Write what an announcement left, once its transaction is committed.
pub(super) fn write_later(log: &EventLog, rest: Receiver<Event>) {
    for event in rest.try_iter() {
        write_event(log, &event);
    }
}

/// A health result: the row's health and a `health_status` event.  Nothing
/// for a container that is gone.
pub fn health(a: &impl Access, plan: &SettlePlan, h: &Health) -> DbResult<()> {
    let Some(container) = row(a, &plan.id)? else {
        return Ok(());
    };
    let json = serde_json::to_string(h).ok();
    update_ext(a, &plan.id, move |e| e.health = json)?;
    write_event(
        &plan.events,
        &container_event(
            &container.id,
            &container.name.clone().unwrap_or_default(),
            "health_status",
        )
        .attr("health_status", h.status.word()),
    );
    Ok(())
}

/// The kernel killed a process of the container for lack of memory.
pub fn oom(a: &impl Access, plan: &SettlePlan) -> DbResult<()> {
    let Some(container) = row(a, &plan.id)? else {
        return Ok(());
    };
    update_ext(a, &plan.id, |e| e.oom_killed = true)?;
    write_event(
        &plan.events,
        &container_event(
            &container.id,
            &container.name.clone().unwrap_or_default(),
            "oom",
        ),
    );
    Ok(())
}

/// The container exited and its restart policy starts it again: it is
/// stopped meanwhile, with its `died` event.
pub fn restarting(
    a: &impl Access,
    plan: &SettlePlan,
    info: &ExitInfo,
    restart_count: u32,
) -> DbResult<()> {
    let Some(container) = row(a, &plan.id)? else {
        return Ok(());
    };
    let (oom, timed_out) = (info.oom, info.timed_out);
    update_ext(a, &plan.id, move |e| {
        e.restart_count = restart_count;
        e.oom_killed |= oom;
        e.timed_out = timed_out;
    })?;
    let (announce, rest) = announce_exit(&plan.events, &container, info, false);
    let (id, finished, code) = (plan.id.clone(), rfc3339(info.finished_ns), info.code);
    a.call(move |c| velarx_db::record_container_restarting(c, &id, &finished, code, announce))?;
    write_later(&plan.events, rest);
    tracing::info!(
        "Container {} exited with code {}, restart {} by its policy",
        plan.id,
        info.code,
        restart_count
    );
    Ok(())
}

/// The monitor started the container again (the first start is the
/// starter's to write).
pub fn started(
    a: &impl Access,
    plan: &SettlePlan,
    pid: i32,
    started_ns: i64,
    restart_count: u32,
) -> DbResult<()> {
    let Some(container) = row(a, &plan.id)? else {
        return Ok(());
    };
    let (id, at, seen) = (plan.id.clone(), rfc3339(started_ns), container.seen());
    let change = velarx_db::StateChange {
        pid: Some(pid),
        started_at: Some(at),
        ..velarx_db::StateChange::to(RecordState::Running)
    };
    a.call(move |c| velarx_db::update_container_state(c, &id, &seen, change))?;
    update_ext(a, &plan.id, move |e| {
        e.restart_count = restart_count;
        e.oom_killed = false;
        e.timed_out = false;
        e.health = None;
    })?;
    tracing::info!("Container {} restarted with PID {}", plan.id, pid);
    // (podman's: `died` when it exited, then these)
    for action in ["restart", "init", "start"] {
        write_event(
            &plan.events,
            &container_event(
                &container.id,
                &container.name.clone().unwrap_or_default(),
                action,
            ),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_that_would_wait_is_left_for_after_the_commit_with_those_after_it() {
        let events = ["died", "cleanup", "remove"]
            .map(|action| container_event("c1", "web", action))
            .to_vec();
        let (tried, seen) = mpsc::channel();
        let (announce, rest) = announcing(events, move |event| {
            tried.send(event.action.clone()).unwrap();
            match event.action.as_str() {
                "died" => Ok(()),
                _ => Err(io::ErrorKind::WouldBlock.into()),
            }
        });
        announce();
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), ["died", "cleanup"]);
        let left: Vec<String> = rest.try_iter().map(|e| e.action).collect();
        assert_eq!(left, ["cleanup", "remove"]);
    }
}
