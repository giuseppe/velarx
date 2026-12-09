// SPDX-License-Identifier: Apache-2.0
//! The restart decisions of the monitor: whether the exit of a container is
//! followed by a restart, and how long the monitor waits before it.
//!
//! Written to be translated (tools/verify): two functions of integers.  What
//! they answer, for every input, is proved in Lean (tools/verify/restart-core).

/// The restart policy of a container.
#[derive(Clone, Copy)]
pub enum Policy {
    /// Never.
    No,
    /// After a failure, `max_retries` times at most (0: no limit).
    OnFailure,
    /// After every exit.
    Always,
    /// As `Always`; a stop on purpose is handled by `stop_requested`.
    UnlessStopped,
}

/// Whether the policy starts the container again after an exit with status
/// `code`, `restarts` restarts made so far: never after a stop on purpose,
/// always when a health check asked for it, else as the policy says.
pub fn should_restart(
    policy: Policy,
    max_retries: u32,
    code: i32,
    stop_requested: bool,
    health_restart: bool,
    restarts: u32,
) -> bool {
    if stop_requested {
        return false;
    }
    if health_restart {
        return true;
    }
    match policy {
        Policy::Always | Policy::UnlessStopped => true,
        Policy::OnFailure => code != 0 && (max_retries == 0 || restarts < max_retries),
        Policy::No => false,
    }
}

/// The wait before the next restart, in milliseconds: it doubles from 100
/// up to 5000.
pub fn delay_ms(restarts: u32) -> u64 {
    if restarts < 6 {
        100u64 << restarts
    } else {
        5000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_ends_the_policy_and_a_health_restart_overrides_it() {
        for p in [
            Policy::No,
            Policy::OnFailure,
            Policy::Always,
            Policy::UnlessStopped,
        ] {
            assert!(!should_restart(p, 0, 1, true, true, 0));
            assert!(should_restart(p, 0, 0, false, true, 0));
        }
    }

    #[test]
    fn on_failure_stops_at_the_limit() {
        assert!(!should_restart(Policy::OnFailure, 2, 0, false, false, 0));
        assert!(should_restart(Policy::OnFailure, 2, 2, false, false, 1));
        assert!(!should_restart(Policy::OnFailure, 2, 2, false, false, 2));
        assert!(should_restart(Policy::OnFailure, 0, 2, false, false, 100));
        assert!(!should_restart(Policy::No, 0, 2, false, false, 0));
        assert!(should_restart(Policy::Always, 0, 0, false, false, 9));
    }

    #[test]
    fn the_delay_doubles_and_stops_at_five_seconds() {
        let ms: Vec<u64> = (0..8).map(delay_ms).collect();
        assert_eq!(ms, [100, 200, 400, 800, 1600, 3200, 5000, 5000]);
        assert_eq!(delay_ms(u32::MAX), 5000);
    }
}
