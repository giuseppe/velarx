// SPDX-License-Identifier: Apache-2.0
//! The decisions on the results of health checks and on the exits of
//! containers: what a result does to the status and the failing streak, what
//! a result of the startup check leads to, how many results the log keeps,
//! and whether an exit is one of an older run.
//!
//! Written to be translated (tools/verify): functions of integers.  What
//! they answer, for every input, is proved in Lean (tools/verify/health-core).

/// The status of a container as its health checks see it.
#[derive(Clone, Copy)]
pub enum Status {
    /// No result yet, or the startup check has not passed.
    Starting,
    Healthy,
    Unhealthy,
    /// The container stopped while a check ran.
    Stopped,
}

/// What the results so far made of a container.
#[derive(Clone, Copy)]
pub struct State {
    pub status: Status,
    /// Failures in a row that counted.
    pub streak: u64,
}

/// What the check says of the run: the failures that make it unhealthy
/// (0 is 1), the start period and when the container started.
#[derive(Clone, Copy)]
pub struct Rules {
    pub retries: u32,
    pub start_period_ns: u64,
    pub started_ns: u64,
}

/// The failures in a row that make a container unhealthy, for `retries`
/// (0 is 1).
pub fn failures_allowed(retries: u32) -> u64 {
    if retries == 0 {
        1
    } else {
        retries as u64
    }
}

/// Whether `end_ns` is in the start period of a container that started at
/// `rules.started_ns` (a period of 0 is no period).
pub fn in_start_period(rules: Rules, end_ns: u64) -> bool {
    if rules.start_period_ns == 0 {
        false
    } else if end_ns < rules.started_ns {
        true
    } else {
        end_ns - rules.started_ns < rules.start_period_ns
    }
}

/// Whether a failure that ended at `end_ns` counts in the streak: not in
/// the start period, unless the container is healthy already.
pub fn counts(status: Status, rules: Rules, end_ns: u64) -> bool {
    matches!(status, Status::Healthy) || !in_start_period(rules, end_ns)
}

/// The streak after a failure: one longer when the failure counts.
fn longer(streak: u64, counts: bool) -> u64 {
    if counts {
        streak.saturating_add(1)
    } else {
        streak
    }
}

/// The state after a result of the regular check: a pass makes the
/// container healthy and the streak 0; a failure that counts makes the
/// streak longer, and the container is unhealthy once the streak reaches
/// the failures allowed.
pub fn judge(state: State, rules: Rules, passed: bool, end_ns: u64) -> State {
    if passed {
        return State {
            status: Status::Healthy,
            streak: 0,
        };
    }
    let streak = longer(state.streak, counts(state.status, rules, end_ns));
    let status = if streak >= failures_allowed(rules.retries) {
        Status::Unhealthy
    } else {
        state.status
    };
    State { status, streak }
}

/// What a result of the startup check leads to.
#[derive(Clone, Copy)]
pub enum Next {
    /// Keep checking.
    Again,
    /// The container has started: the regular check begins.
    Passed,
    /// Too many failures: the container is restarted, and the startup
    /// check begins again.
    Restart,
}

/// The decision and the counts of the startup check after a result.
#[derive(Clone, Copy)]
pub struct Startup {
    pub next: Next,
    /// The passes and failures so far (0 and 0 when the check is over).
    pub passes: u32,
    pub failures: u32,
}

/// A count of the startup check, one more when `counted`.
fn bump(n: u32, counted: bool) -> u32 {
    if counted {
        n.saturating_add(1)
    } else {
        n
    }
}

/// The passes the startup check needs: `successes`, but at least 1.
fn passes_needed(successes: u32) -> u32 {
    if successes == 0 {
        1
    } else {
        successes
    }
}

/// What a result of the startup check leads to, `passes` passes and
/// `failures` failures made so far: it passes with `successes` passes (0 is
/// 1), and restarts the container with `retries` failures (0: never).
pub fn startup(passes: u32, failures: u32, successes: u32, retries: u32, passed: bool) -> Startup {
    let passes = bump(passes, passed);
    let failures = bump(failures, !passed);
    if passes >= passes_needed(successes) {
        Startup {
            next: Next::Passed,
            passes: 0,
            failures: 0,
        }
    } else if retries > 0 && failures >= retries {
        Startup {
            next: Next::Restart,
            passes: 0,
            failures: 0,
        }
    } else {
        Startup {
            next: Next::Again,
            passes,
            failures,
        }
    }
}

/// How many results the log keeps, for the count the check asks: with no
/// limit (0) or a count beyond 10000, 10000, a bound for the memory of the
/// monitor.
pub fn kept_results(asked: u32) -> usize {
    let asked = asked as usize;
    if asked == 0 || asked > 10_000 {
        10_000
    } else {
        asked
    }
}

/// How many of the oldest results of a log of `len` are dropped to keep
/// `kept`.
pub fn excess_results(len: usize, kept: usize) -> usize {
    len.saturating_sub(kept)
}

/// Whether an exit is the exit of a run older than the one the database
/// has (`current_run`), when the exit says when its run started
/// (`exit_run`), both as times: a late exit of the old run must not stop
/// the new one.  A time that is unknown never makes an exit stale.
pub fn exit_is_stale(exit_run: Option<i64>, current_run: Option<i64>) -> bool {
    match (exit_run, current_run) {
        (Some(exit), Some(current)) => exit < current,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(retries: u32, period_ms: u64) -> Rules {
        Rules {
            retries,
            start_period_ns: period_ms * 1_000_000,
            started_ns: 0,
        }
    }

    fn fail(state: State, rules: Rules, end_s: u64) -> State {
        judge(state, rules, false, end_s * 1_000_000_000)
    }

    fn at(status: Status, streak: u64) -> State {
        State { status, streak }
    }

    #[test]
    fn a_pass_heals_and_failures_reach_the_retries() {
        let r = rules(3, 0);
        let s = fail(at(Status::Starting, 0), r, 1);
        assert!(matches!(s.status, Status::Starting) && s.streak == 1);
        let s = fail(fail(s, r, 2), r, 3);
        assert!(matches!(s.status, Status::Unhealthy) && s.streak == 3);
        let s = judge(s, r, true, 0);
        assert!(matches!(s.status, Status::Healthy) && s.streak == 0);
        // no retries is one
        let s = fail(at(Status::Starting, 0), rules(0, 0), 1);
        assert!(matches!(s.status, Status::Unhealthy));
    }

    #[test]
    fn the_start_period_spares_all_but_a_healthy_container() {
        let r = rules(2, 10_000);
        let s = fail(at(Status::Starting, 0), r, 9);
        assert_eq!(s.streak, 0);
        let s = fail(s, r, 10);
        assert_eq!(s.streak, 1);
        let s = fail(at(Status::Healthy, 0), r, 1);
        assert_eq!(s.streak, 1);
        // before the start counts as inside
        let s = Rules { started_ns: 5, ..r };
        assert_eq!(judge(at(Status::Starting, 0), s, false, 1).streak, 0);
        // a period beyond the clock does not overflow
        for ns in [i64::MAX as u64, u64::MAX] {
            let s = Rules {
                start_period_ns: ns,
                started_ns: u64::MAX,
                ..r
            };
            assert_eq!(judge(at(Status::Starting, 0), s, false, u64::MAX).streak, 0);
        }
    }

    #[test]
    fn the_startup_check_passes_or_restarts() {
        let again = |s: Startup| matches!(s.next, Next::Again).then_some((s.passes, s.failures));
        assert_eq!(again(startup(0, 0, 2, 0, false)), Some((0, 1)));
        assert_eq!(again(startup(0, 1, 2, 0, true)), Some((1, 1)));
        assert!(matches!(startup(1, 1, 2, 0, true).next, Next::Passed));
        assert!(matches!(startup(0, 0, 0, 0, true).next, Next::Passed));
        assert!(matches!(startup(0, 1, 0, 2, false).next, Next::Restart));
        assert_eq!(
            again(startup(0, u32::MAX, 0, 0, false)),
            Some((0, u32::MAX))
        );
        let s = startup(u32::MAX, 0, 0, 2, false);
        assert!(matches!(s.next, Next::Passed) && (s.passes, s.failures) == (0, 0));
    }

    #[test]
    fn the_log_keeps_the_last_results() {
        assert_eq!(kept_results(0), 10_000);
        assert_eq!(kept_results(5), 5);
        assert_eq!(kept_results(u32::MAX), 10_000);
        assert_eq!(excess_results(9, 5), 4);
        assert_eq!(excess_results(3, 5), 0);
    }

    #[test]
    fn only_an_exit_of_an_older_run_is_stale() {
        assert!(exit_is_stale(Some(1), Some(2)));
        assert!(!exit_is_stale(Some(2), Some(2)));
        assert!(!exit_is_stale(Some(3), Some(2)));
        assert!(!exit_is_stale(None, Some(2)));
        assert!(!exit_is_stale(Some(1), None));
    }
}
