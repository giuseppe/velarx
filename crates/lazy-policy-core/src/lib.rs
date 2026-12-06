// SPDX-License-Identifier: Apache-2.0
//! The decisions of the lazy policies (`--lazy=full`, `progressive`,
//! `on-demand`): which fetches a policy allows, which pulls a completer
//! may take, what a pull or a container that meets a pull in progress
//! changes, and whether a layer has the window of a miss.  The shells
//! (`velarx-proto`, `velarx-content`, `velarx-core`) call these functions
//! and do the I/O; the states of the pull files and the text of a policy
//! are theirs.
//!
//! Written to be translated (tools/verify): enums, `match`, one loop.
//! What the functions answer, for every policy, reason and state, is proved
//! in Lean (tools/verify/lazy-policy-core).

/// How much of the image a pull fetches, and when: the choice of
/// `--lazy[=POLICY]`.
#[derive(Clone, Copy)]
pub enum Policy {
    /// The image is fetched whole; nothing goes the lazy way
    Full,
    /// The files when they are read, and the rest completed in the
    /// background
    Progressive,
    /// Only the files a container reads, and never a completion
    OnDemand,
}

/// Why the engine fetches a file of a lazy image.
#[derive(Clone, Copy)]
pub enum Reason {
    /// A container asked for the file
    Miss,
    /// The file is a neighbour of a missed one
    Window,
    /// The file is in the start set planned at the pull
    StartSet,
    /// The file is in the startup profile of the image
    StartupProfile,
    /// The file is the program of a container being created, or a library
    /// its loader reads
    Program,
    /// The completion of the pull in the background
    Completion,
}

/// Whether the engine may fetch a file of a lazy image for `reason` under
/// `policy`.  `Full` never fetches the lazy way: all its files come with
/// the pull.
pub fn may_fetch(policy: Policy, reason: Reason) -> bool {
    match policy {
        Policy::Full => false,
        Policy::Progressive => true,
        Policy::OnDemand => matches!(reason, Reason::Miss),
    }
}

/// Whether a pull of `policy` is a lazy one: its files come after the pull.
pub fn is_lazy(policy: Policy) -> bool {
    !matches!(policy, Policy::Full)
}

/// The state a pull that is not committed is in.
#[derive(Clone, Copy)]
pub enum State {
    /// Waiting for a completer
    Queued,
    /// A completer fetches the files
    Running,
    /// The registry wants credentials the engine does not have
    NeedsCredentials,
    /// The file system is full; retried
    WaitingForSpace,
    /// An `on-demand` pull: nothing completes it
    OnDemand,
    /// An error that retrying cannot fix
    Failed,
    /// Removed by the user
    Cancelled,
}

/// The states a pull is published in or opened in.
#[derive(Clone, Copy)]
pub enum Open {
    /// `Queued`
    Queued,
    /// `OnDemand`
    OnDemand,
}

/// Whether a completer is to take a pull in this state.
pub fn is_open(state: State) -> bool {
    matches!(
        state,
        State::Queued | State::Running | State::WaitingForSpace
    )
}

/// The state a pull of `policy` is published in.
pub fn initial_state(policy: Policy) -> Open {
    match policy {
        Policy::OnDemand => Open::OnDemand,
        Policy::Full | Policy::Progressive => Open::Queued,
    }
}

/// The policy of a pull that is in progress, as its state says: an
/// on-demand one is in its own state until a command opens it, every other
/// pull in progress is progressive (a `full` pull is not left in progress).
pub fn pull_policy(state: State) -> Policy {
    match state {
        State::OnDemand => Policy::OnDemand,
        _ => Policy::Progressive,
    }
}

/// The policy of a pull whose state could not be read (`None`): the
/// default one, progressive, as for a pull that was made before the
/// policies; else the policy of its state.  The one place that decides what
/// an unreadable state means.
pub fn known_policy(state: Option<State>) -> Policy {
    match state {
        Some(state) => pull_policy(state),
        None => Policy::Progressive,
    }
}

/// What a pull of `policy` does to the pull that is already published in
/// `there`: the state to put it in, or none (it goes on as it is).  A pull
/// that waits for credentials is opened again, as the command that
/// completes it was; one that failed or was cancelled starts over as the
/// new pull says; any other is joined as it is.
pub fn join(there: State, policy: Policy) -> Option<Open> {
    match there {
        State::NeedsCredentials => Some(Open::Queued),
        State::Failed | State::Cancelled => Some(initial_state(policy)),
        State::Queued | State::Running | State::WaitingForSpace | State::OnDemand => None,
    }
}

/// What a command that wants the whole image (a pull without `--lazy`,
/// `image complete`, a `run` without `--lazy`) does to the pull in `state`.
pub enum Asked {
    /// The pull was removed: the command fails
    Refused,
    /// A completer has it: nothing to do
    Goes,
    /// Open it (`Queued`)
    Reopen,
}

/// What a command that wants the whole image does to the pull in `state`.
pub fn whole_asked(state: State) -> Asked {
    match state {
        State::Cancelled => Asked::Refused,
        State::Queued | State::Running | State::WaitingForSpace => Asked::Goes,
        State::NeedsCredentials | State::OnDemand | State::Failed => Asked::Reopen,
    }
}

/// What a container made with `--lazy[=POLICY]` does with the pull it finds
/// in progress.
pub enum Run {
    /// Complete the pull, then run on the image
    CompleteFirst,
    /// Run on the pull as it is
    OnThePull,
}

/// What a container of the policy `requested` does with a pull in progress:
/// without `--lazy` the pull is finished first; with any lazy policy it
/// runs on the pull as it is, whatever policy the pull has.
pub fn run_on(requested: Policy) -> Run {
    if is_lazy(requested) {
        Run::OnThePull
    } else {
        Run::CompleteFirst
    }
}

/// Whether a container that asked for `requested` runs on a pull of another
/// policy than it named (the engine says so): `pull` is the policy of the
/// pull, as [`pull_policy`] gives it.
pub fn run_differs(pull: Policy, requested: Policy) -> bool {
    matches!(pull, Policy::OnDemand) != matches!(requested, Policy::OnDemand)
}

/// The window of a layer, one pull at a time: `seen` is the window so far
/// and `pull` the state of the next pull that names the layer (`None`: it
/// could not be read, see [`known_policy`]).  A pull whose policy allows the
/// window gives the layer its window.
pub fn window_with(seen: bool, pull: Option<State>) -> bool {
    seen || may_fetch(known_policy(pull), Reason::Window)
}

/// Whether a miss in a layer may fetch its neighbours: the states of the
/// pulls that name the layer are in `pulls`.
pub fn layer_window(pulls: &[Option<State>]) -> bool {
    let mut window = false;
    let mut i = 0;
    while i < pulls.len() {
        window = window_with(window, pulls[i]);
        i += 1;
    }
    window
}

/// The window of a layer a pull of `policy` names, when the engine already
/// holds the layer with the window `kept`: a layer a window-giving pull
/// names keeps its window.
pub fn window_after(policy: Policy, kept: bool) -> bool {
    may_fetch(policy, Reason::Window) || kept
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICIES: [Policy; 3] = [Policy::Full, Policy::Progressive, Policy::OnDemand];
    const REASONS: [Reason; 6] = [
        Reason::Miss,
        Reason::Window,
        Reason::StartSet,
        Reason::StartupProfile,
        Reason::Program,
        Reason::Completion,
    ];
    const STATES: [State; 7] = [
        State::Queued,
        State::Running,
        State::NeedsCredentials,
        State::WaitingForSpace,
        State::OnDemand,
        State::Failed,
        State::Cancelled,
    ];

    #[test]
    fn on_demand_fetches_only_a_miss_and_progressive_everything() {
        for r in REASONS {
            assert!(may_fetch(Policy::Progressive, r));
            assert!(!may_fetch(Policy::Full, r));
            assert_eq!(may_fetch(Policy::OnDemand, r), matches!(r, Reason::Miss));
        }
    }

    #[test]
    fn a_pull_is_published_open_unless_it_is_on_demand() {
        for p in POLICIES {
            let state = match initial_state(p) {
                Open::Queued => State::Queued,
                Open::OnDemand => State::OnDemand,
            };
            assert_eq!(is_open(state), !matches!(p, Policy::OnDemand));
        }
        assert!(!is_open(State::OnDemand));
    }

    #[test]
    fn a_pull_in_progress_is_never_changed_by_another_pull() {
        for p in POLICIES {
            for s in [
                State::Queued,
                State::Running,
                State::WaitingForSpace,
                State::OnDemand,
            ] {
                assert!(join(s, p).is_none());
            }
        }
    }

    #[test]
    fn only_a_command_for_the_whole_image_opens_an_on_demand_pull() {
        for p in POLICIES {
            assert!(join(State::OnDemand, p).is_none());
        }
        assert!(matches!(whole_asked(State::OnDemand), Asked::Reopen));
        for s in STATES {
            // (whole_asked and is_open agree)
            assert_eq!(is_open(s), matches!(whole_asked(s), Asked::Goes));
        }
    }

    #[test]
    fn the_window_is_off_only_when_every_pull_is_on_demand() {
        assert!(!layer_window(&[]));
        let od = Some(State::OnDemand);
        assert!(!layer_window(&[od, od]));
        for s in STATES {
            assert_eq!(
                layer_window(&[od, Some(s), od]),
                !matches!(s, State::OnDemand)
            );
        }
        // (a state that could not be read is a progressive pull's)
        assert!(layer_window(&[od, None]));
        assert!(matches!(known_policy(None), Policy::Progressive));
        assert!(matches!(
            known_policy(Some(State::OnDemand)),
            Policy::OnDemand
        ));
        assert!(window_after(Policy::Progressive, false));
        assert!(window_after(Policy::OnDemand, true));
        assert!(!window_after(Policy::OnDemand, false));
    }

    #[test]
    fn a_container_runs_on_the_pull_whatever_its_policy() {
        assert!(matches!(run_on(Policy::Full), Run::CompleteFirst));
        assert!(matches!(run_on(Policy::Progressive), Run::OnThePull));
        assert!(matches!(run_on(Policy::OnDemand), Run::OnThePull));
        assert!(run_differs(Policy::OnDemand, Policy::Progressive));
        assert!(!run_differs(Policy::OnDemand, Policy::OnDemand));
        assert!(!run_differs(Policy::Progressive, Policy::Progressive));
    }
}
