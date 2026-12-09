// SPDX-License-Identifier: Apache-2.0
//! The decisions of the monitor on numbers and flags: when the output of the
//! container is not read, which connections are dropped for being idle, the
//! timeout of `poll(2)`, which calls are served in which state, and the
//! status a container exits with.
//!
//! Written to be translated (tools/verify): functions of integers, flags and
//! small enums, no loops.  What they answer, for every input, is proved in
//! Lean (tools/verify/monitor-core).

/// Where a container is in its life, as clients are told.
#[derive(Clone, Copy)]
pub enum Phase {
    /// Made, waiting for `Start`.
    Created,
    Running,
    Paused,
    /// A stop is under way.
    Stopping,
    /// Exited, the exit recorded.
    Exited,
    /// Exited for good and being removed.
    Removing,
    /// Gone.
    Removed,
}

/// What `Remove` does.
#[derive(Clone, Copy)]
pub enum Removal {
    /// The monitor does not remove the container.
    Refused,
    /// It is removed already: answer with the status.
    AlreadyRemoved,
    /// A removal is under way: wait for it.
    Wait,
    /// Never started: remove it where it is.
    RemoveCreated,
    /// It runs: refused without `force`.
    NeedsForce,
    /// Remove it, stopping it first if it runs.
    Remove,
}

/// Whether a client holds the output of the container back: a reader of the
/// output (an attach client, or the owner of an exec that runs) with more
/// than `high_water` bytes queued.
pub fn holds_output(reader: bool, queued: usize, high_water: usize) -> bool {
    reader && queued > high_water
}

/// Whether the output of the container is read, `held` when some client
/// holds it back: always once its init exited (what the pipes have left is
/// all there is and the drain's time runs), else only when no one holds it.
pub fn reads_output(held: bool, init_exited: bool) -> bool {
    init_exited || !held
}

/// Whether a client with `queued` bytes waiting is too slow: it is dropped
/// above `max_queue`.
pub fn over_limit(queued: usize, max_queue: usize) -> bool {
    queued > max_queue
}

/// Whether a new connection is taken: from a trusted peer, while fewer than
/// `max_clients` are open.
pub fn accepts_client(clients: usize, max_clients: usize, trusted: bool) -> bool {
    trusted && clients < max_clients
}

/// Whether a connection goes after the hello limit: it has not said what it
/// wants (`fresh`), no stream runs on it, nothing is queued for it, it is
/// not closing and no call of it waits for an answer.
pub fn idle_limited(
    fresh: bool,
    stream: bool,
    replies_pending: bool,
    closing: bool,
    waiting: bool,
) -> bool {
    fresh && !stream && !replies_pending && !closing && !waiting
}

/// `ms` milliseconds as a timeout of `poll(2)`: at least 0 (a negative one
/// would wait without end) and at most `i32::MAX` (2147483647).
#[allow(clippy::manual_clamp)] // (`clamp` is a library call the proofs would model)
pub fn poll_ms(ms: i64) -> i64 {
    if ms < 0 {
        0
    } else if ms > 2_147_483_647 {
        2_147_483_647
    } else {
        ms
    }
}

/// The timeout of `poll(2)` for a deadline `left` milliseconds away (none:
/// no deadline, -1 waits without end): a millisecond more than what is left,
/// so that the deadline has passed when it returns, and at most `i32::MAX`.
pub fn poll_timeout(left: Option<i64>) -> i64 {
    match left {
        None => -1,
        Some(l) => {
            let m = poll_ms(l);
            if m == 2_147_483_647 {
                2_147_483_647
            } else {
                m + 1
            }
        }
    }
}

/// Whether a limit of `limit_ms` is reached by something that has gone on
/// for `elapsed_ms` (a client idle, stalled or closing): at the limit, not
/// before.
pub fn expired(elapsed_ms: i64, limit_ms: i64) -> bool {
    elapsed_ms >= limit_ms
}

/// The milliseconds left of a limit of `limit_ms` after `elapsed_ms` (not
/// negative): 0 once it is reached.
pub fn time_left(elapsed_ms: i64, limit_ms: i64) -> i64 {
    if elapsed_ms >= limit_ms {
        0
    } else {
        limit_ms - elapsed_ms
    }
}

/// The sooner of two deadlines, in milliseconds from now (none: no
/// deadline).
pub fn soonest(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match a {
        None => b,
        Some(x) => match b {
            None => Some(x),
            Some(y) => {
                if x < y {
                    Some(x)
                } else {
                    Some(y)
                }
            }
        },
    }
}

/// Where the container is as clients are told, from the state the monitor
/// keeps and what is going on: a container that never started and is
/// removed, or one that exited and is being removed, is `Removing`; one that
/// runs is `Paused` when frozen, else `Stopping` when a stop was asked.
pub fn run_state(
    state: Phase,
    removing_created: bool,
    removing_exited: bool,
    running: bool,
    paused: bool,
    stopping: bool,
) -> Phase {
    match state {
        Phase::Created if removing_created => Phase::Removing,
        Phase::Exited if removing_exited => Phase::Removing,
        Phase::Running if running && paused => Phase::Paused,
        Phase::Running if running && stopping => Phase::Stopping,
        other => other,
    }
}

/// Whether the boot connection is served: until it made the container
/// (`waiting`) only `Create` is.
pub fn boot_admits(waiting: bool, is_create: bool) -> bool {
    !waiting || is_create
}

/// Whether `Stop` is served: not while the container was never started
/// (`state` is the state the monitor keeps).
pub fn stop_admits(state: Phase) -> bool {
    !matches!(state, Phase::Created)
}

/// Whether `Kill` is served: an init that has not exited, of a container
/// that was started.
pub fn kill_admits(has_init: bool, init_exited: bool, state: Phase) -> bool {
    has_init && !init_exited && !matches!(state, Phase::Created)
}

/// Whether `Quit` is served: only a container that was never started.
pub fn quit_admits(state: Phase) -> bool {
    matches!(state, Phase::Created)
}

/// Whether `Pause` (`pause`) or `Resume` is served: the container runs and
/// is not paused for a `Pause`, paused for a `Resume`.
pub fn pause_admits(pause: bool, paused: bool, running: bool) -> bool {
    running && pause != paused
}

/// Whether `RunHealthCheck` is served: a health check is configured and
/// the container runs.
pub fn health_check_admits(has_tracker: bool, state: Phase, init_exited: bool) -> bool {
    has_tracker && matches!(state, Phase::Running) && !init_exited
}

/// What `Remove` does in the state `phase` (as clients are told), with or
/// without `force`.
pub fn remove_verdict(plan_absent: bool, phase: Phase, force: bool) -> Removal {
    if plan_absent {
        return Removal::Refused;
    }
    match phase {
        Phase::Removed => Removal::AlreadyRemoved,
        Phase::Removing => Removal::Wait,
        Phase::Created => Removal::RemoveCreated,
        Phase::Running | Phase::Paused | Phase::Stopping if !force => Removal::NeedsForce,
        _ => Removal::Remove,
    }
}

/// The status the container exited with: 0 after a checkpoint (CRIU killed
/// it, no failure), -1 when its time limit ended it, else the status of its
/// init, 255 when there is none.
#[allow(clippy::manual_unwrap_or)] // (`unwrap_or` is a library call the proofs would model)
pub fn exit_code(checkpointed: bool, timed_out: bool, status: Option<i32>) -> i32 {
    if checkpointed {
        0
    } else if timed_out {
        -1
    } else {
        match status {
            Some(c) => c,
            None => 255,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLL_MAX: i64 = i32::MAX as i64;

    const ALL: [Phase; 7] = [
        Phase::Created,
        Phase::Running,
        Phase::Paused,
        Phase::Stopping,
        Phase::Exited,
        Phase::Removing,
        Phase::Removed,
    ];

    #[test]
    fn output_is_held_back_by_a_slow_reader_until_the_init_exits() {
        assert!(holds_output(true, 11, 10));
        assert!(!holds_output(true, 10, 10));
        assert!(!holds_output(false, 1 << 40, 10));
        assert!(!reads_output(true, false));
        assert!(reads_output(true, true));
        assert!(reads_output(false, false));
    }

    #[test]
    fn clients_are_limited() {
        assert!(over_limit(5, 4));
        assert!(!over_limit(4, 4));
        assert!(accepts_client(127, 128, true));
        assert!(!accepts_client(128, 128, true));
        assert!(!accepts_client(0, 128, false));
        assert!(idle_limited(true, false, false, false, false));
        assert!(!idle_limited(true, false, false, false, true));
        assert!(!idle_limited(false, false, false, false, false));
    }

    #[test]
    fn limits_are_reached_at_their_time() {
        assert!(!expired(9, 10) && expired(10, 10) && expired(11, 10));
        assert_eq!(time_left(3, 10), 7);
        assert_eq!(time_left(10, 10), 0);
        assert_eq!(time_left(0, i64::MAX), i64::MAX);
        assert_eq!(soonest(None, None), None);
        assert_eq!(soonest(Some(4), None), Some(4));
        assert_eq!(soonest(None, Some(4)), Some(4));
        assert_eq!(soonest(Some(4), Some(2)), Some(2));
        assert_eq!(soonest(Some(2), Some(4)), Some(2));
    }

    #[test]
    fn the_poll_timeout_is_one_more_and_clamped() {
        assert_eq!(poll_timeout(None), -1);
        assert_eq!(poll_timeout(Some(0)), 1);
        assert_eq!(poll_timeout(Some(9)), 10);
        assert_eq!(poll_timeout(Some(-5)), 1);
        assert_eq!(poll_timeout(Some(POLL_MAX - 1)), POLL_MAX);
        assert_eq!(poll_timeout(Some(i64::MAX)), POLL_MAX);
        assert_eq!(poll_ms(i64::MIN), 0);
        assert_eq!(poll_ms(7), 7);
    }

    #[test]
    fn the_state_clients_are_told() {
        let seen = |s, rc, re, run, p, st| run_state(s, rc, re, run, p, st) as u8;
        assert_eq!(
            seen(Phase::Created, true, false, false, false, false),
            Phase::Removing as u8
        );
        assert_eq!(
            seen(Phase::Exited, false, true, false, false, false),
            Phase::Removing as u8
        );
        assert_eq!(
            seen(Phase::Running, false, false, true, true, true),
            Phase::Paused as u8
        );
        assert_eq!(
            seen(Phase::Running, false, false, true, false, true),
            Phase::Stopping as u8
        );
        assert_eq!(
            seen(Phase::Running, false, false, false, true, true),
            Phase::Running as u8
        );
    }

    #[test]
    fn the_admission_of_calls() {
        assert!(boot_admits(false, false) && boot_admits(true, true) && !boot_admits(true, false));
        assert!(!stop_admits(Phase::Created) && stop_admits(Phase::Running));
        assert!(kill_admits(true, false, Phase::Running));
        assert!(!kill_admits(true, true, Phase::Running));
        assert!(!kill_admits(true, false, Phase::Created));
        assert!(!kill_admits(false, false, Phase::Running));
        assert!(quit_admits(Phase::Created) && !quit_admits(Phase::Exited));
        assert!(pause_admits(true, false, true) && pause_admits(false, true, true));
        assert!(!pause_admits(true, true, true) && !pause_admits(false, false, true));
        assert!(!pause_admits(true, false, false));
        assert!(health_check_admits(true, Phase::Running, false));
        assert!(!health_check_admits(true, Phase::Paused, false));
    }

    #[test]
    fn remove_of_a_running_container_needs_force() {
        for p in ALL {
            let r = remove_verdict(false, p, false) as u8;
            let f = remove_verdict(false, p, true) as u8;
            let running = matches!(p, Phase::Running | Phase::Paused | Phase::Stopping);
            assert_eq!(r == Removal::NeedsForce as u8, running);
            assert_ne!(f, Removal::NeedsForce as u8);
            assert_eq!(remove_verdict(true, p, true) as u8, Removal::Refused as u8);
        }
    }

    #[test]
    fn the_exit_code() {
        assert_eq!(exit_code(true, true, Some(3)), 0);
        assert_eq!(exit_code(false, true, Some(3)), -1);
        assert_eq!(exit_code(false, false, Some(3)), 3);
        assert_eq!(exit_code(false, false, None), 255);
    }
}
