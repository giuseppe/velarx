-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/lazy-policy-core, the decisions of the lazy
-- policies (`--lazy=full`, `--lazy=progressive` and `--lazy=on-demand`), in words and in
-- statements, with no proof.  This file is what a reviewer reads; Lean checks the rest (the proofs
-- are in Claims.lean).
--
-- Why it is needed: the policy of a pull decides which fetches the engine makes without a
-- container asking, which pulls a completer takes, and what happens when a command meets a pull in
-- progress.  An on-demand pull that is completed by mistake, or that gets the files that follow a
-- miss, fetches what nobody read; a progressive pull that a command leaves open for ever is never
-- complete.  Before this crate the decisions were `if` lines in six places of velarx-proto,
-- velarx-content and velarx-core; they are one table here, and the shells call it.  The unit tests
-- of the shells look at a few cases; the claims below are for EVERY policy, reason and state.
--
-- Read before this file: crates/lazy-policy-core/src/lib.rs (about 200 lines), and the section
-- "Lazy pulls" of the documentation for what the three policies mean.
--
-- Vocabulary.  A `Policy` is what `--lazy[=POLICY]` names.  A `Reason` is why the engine fetches a
-- file of a lazy image: `Miss` (a container asked for it), `Window` (it follows a missed file),
-- `StartSet` and `StartupProfile` (the files a start is known to read, fetched at the pull),
-- `Program` (the program of a container being created, and what its loader reads) and
-- `Completion` (the pull completed in the background).  A `State` is the state of a pull that is
-- not committed (the `state.json` of its staging directory); `Failed` stands for every failure
-- and `Cancelled` for a pull the user removed.  `Open` is the two states a pull is published in
-- or opened in: `Queued` and `OnDemand`.  "A pull in progress" is one in `Queued`, `Running`,
-- `WaitingForSpace` or `OnDemand`.
--
-- Index.
--
--   Claimed (for every policy, reason and state; the function returns, and):
--     OnDemandFetchesOnlyAMiss              `may_fetch`: under on-demand, a fetch is allowed exactly
--                                           when the reason is a miss
--     ProgressiveFetchesForEveryReason      `may_fetch`: under progressive, for every reason
--     NoFetchWithoutALazyPolicy             `may_fetch`: whatever is allowed, the policy is lazy
--     AMissIsServedUnderEveryLazyPolicy     `may_fetch`: a container's read is never refused
--     LazyPoliciesAreAllButFull             `is_lazy`
--     TheStatesACompleterTakes              `is_open`: exactly queued, running and waiting for
--                                           space
--     NoCompleterTakesAnOnDemandPull        `is_open`, `pull_policy`
--     ANewPullIsOpenUnlessOnDemand          `initial_state`, `is_open`: the state a pull is
--                                           published in
--     ANewPullKeepsItsPolicy                `initial_state`, `pull_policy`: only an on-demand
--                                           policy gives an on-demand pull
--     AJoinNeverChangesAPullInProgress      `join`: a pull that meets one in progress changes
--                                           nothing, whatever its policy
--     AJoinOpensAPullThatWaitsForCredentials  `join`: opened again, whatever the new policy
--     AJoinStartsOverWhatStopped            `join`: a failed or cancelled pull starts as the new
--                                           pull says
--     TheWholeImageIsAskedFor               `whole_asked`: what a pull, `image complete` or a run
--                                           without `--lazy` does to each state
--     ARunWithoutLazyCompletesFirst         `run_on`: no `--lazy`, or `--lazy=full`, completes
--                                           first; any lazy policy runs on the pull as it is
--     TheNoteOfAnotherPolicy                `run_differs`: the engine notes a container whose
--                                           policy is on-demand where the pull's is not, or the
--                                           reverse
--     TheProgramIsFetchedAheadOnlyOfAPullThatIsNotOnDemand
--                                           `pull_policy`, `may_fetch` for `Program`
--     AnUnreadableStateIsProgressive        `known_policy`: a pull whose state could not be read has
--                                           the progressive policy, the others that of their state
--     TheWindowOfALayer                     `layer_window`: off exactly when every pull that names
--                                           the layer is on-demand (a loop over the pulls; an
--                                           unreadable state is a progressive pull's)
--     AnOnDemandPullGivesNoWindow           `window_after`: it neither gives nor takes away
--     AProgressivePullGivesTheWindow        `window_after`
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models
--   Aeneas has of the library; Lean itself.
--
--   Not claimed:
--   - that the shells call these functions where they decide.  The calls are in velarx-proto
--     (`LazyPolicy::is_lazy`, `may_fetch`), velarx-content (`PullState::is_open`, `join` in
--     `publish_pull_after`, `initial_state`) and velarx-core (`pull.rs`, `lazy_fetch.rs`,
--     `completer.rs`, `create.rs`, `pulls.rs`).  Only crates/content/src/pull/staged.rs has
--     tests against tables written apart from the code (`join`, `initial_state`, `is_open`,
--     the policy of a state).  `may_fetch` in `fetch_start_set` and the window of a layer are
--     tested in lazy_fetch.rs and by tests/integration/completer_tests.rs; `run_on`,
--     `run_differs` and `pull_policy` in create.rs, `whole_asked` in completer.rs and the
--     profile in `pull.rs` only by the end to end tests (tests/e2e/bats/lazy-policy.bats) and
--     the integration tests, which a change of one of them may not fail;
--   - the miss path itself: a read of a file of a layer fetches it under every lazy policy, and
--     the code that does it does not ask `may_fetch` by design (`AMissIsServedUnderEveryLazyPolicy`
--     is the table's answer, not a check of that code);
--   - the reading of the policy text (`NAME[:KEY=VALUE,...]`, the names, a key twice): crates/
--     proto/src/lazy.rs, tested; it works on text, which this crate does not read;
--   - that a pull in a state is really in it (the file `state.json`, the lease of the completer,
--     the process that holds it), and that a `Reopen` is carried out;
--   - that a pull in progress stays in one policy beyond what `join` and `whole_asked` do: the
--     policy of a pull is its state (`pull_policy`), so a command that writes another state
--     changes it, and no function of this crate takes a container and answers a state (a
--     container never changes the policy of a pull: there is no such function to call);
--   - that every file is eventually fetched (liveness: tests/integration/completer_tests.rs and
--     tests/e2e/bats/lazy-policy.bats compare the files of a completed pull with those of a full
--     one; what a completion may do is tools/verify/lazy-core's), nor the order or timing of any
--     fetch;
--   - that the order of `layer_window` is the order of the pulls (the window is an "or" over
--     them, so none matters).
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   `s.val` is the list a slice holds; `s ∈ l` is "s is an element of the list l"; `¬` is "not".
import Proved
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_lazy_policy_core
namespace LazyPolicyCore

/-- The state a pull that was published in the state `o` is in. -/
def _root_.velarx_lazy_policy_core.Open.asState : Open → State
  | Open.Queued => State.Queued
  | Open.OnDemand => State.OnDemand

/-- **Under on-demand, only a miss is fetched.**  `may_fetch OnDemand reason` allows a fetch
exactly when the reason is a `Miss`, the file a container asked for.  So no start set, no startup
profile, no program ahead of a container, no neighbour of a missed file and no completion is
allowed, whatever else the code does around them.

NOT said: that the shells ask (see the index). -/
def OnDemandFetchesOnlyAMiss : Prop :=
  ∀ reason, may_fetch Policy.OnDemand reason ⦃ allowed => allowed = true ↔ reason = Reason.Miss ⦄

/-- **Under progressive, every reason allows a fetch.**  This is what a bare `--lazy` has been:
the start set, the profile, the program, the window, the completion, and a container's miss.

NOT said: how many files are fetched at once or in which order. -/
def ProgressiveFetchesForEveryReason : Prop :=
  ∀ reason, may_fetch Policy.Progressive reason ⦃ allowed => allowed = true ⦄

/-- **Nothing is fetched the lazy way without a lazy policy.**  Whatever `policy` and `reason`,
if `may_fetch` allows the fetch then `is_lazy policy` is true; so under `Full`, whose files all
come with the pull, no reason allows one.

NOT said: that a full pull is complete (that is the pull's). -/
def NoFetchWithoutALazyPolicy : Prop :=
  ∀ policy reason, may_fetch policy reason ⦃ allowed =>
    allowed = true → is_lazy policy ⦃ lazy => lazy = true ⦄ ⦄

/-- **A container's read is served under every lazy policy.**  Whatever the lazy `policy`, a `Miss`
is allowed: an on-demand image is not one whose files cannot be read.

NOT said: that the read is served by the code that does it (see the index). -/
def AMissIsServedUnderEveryLazyPolicy : Prop :=
  ∀ policy, is_lazy policy ⦃ lazy =>
    lazy = true → may_fetch policy Reason.Miss ⦃ allowed => allowed = true ⦄ ⦄

/-- **`is_lazy` is every policy but `Full`.** -/
def LazyPoliciesAreAllButFull : Prop :=
  ∀ policy, is_lazy policy ⦃ lazy => lazy = true ↔ ¬ policy = Policy.Full ⦄

/-- **The states a completer takes.**  `is_open state` is true exactly for a pull that is queued,
running or waiting for space.  A pull that waits for credentials, one that failed, one that was
cancelled and an on-demand one are not taken: a completer started by `resume_pulls` or by
`ensure_completer` leaves them to a command.

NOT said: which completer takes the pull, or when. -/
def TheStatesACompleterTakes : Prop :=
  ∀ state, is_open state ⦃ taken =>
    taken = true ↔ (state = State.Queued ∨ state = State.Running ∨ state = State.WaitingForSpace) ⦄

/-- **No completer takes an on-demand pull.**  If a completer takes a pull in `state`, the pull is
not an on-demand one (`pull_policy state` is not `OnDemand`): an on-demand pull is completed only
after a command opens it (`TheWholeImageIsAskedFor`).

NOT said: what the pull's state is made of in the staging directory. -/
def NoCompleterTakesAnOnDemandPull : Prop :=
  ∀ state, is_open state ⦃ taken =>
    taken = true → pull_policy state ⦃ policy => ¬ policy = Policy.OnDemand ⦄ ⦄

/-- **A new pull is open unless its policy is on-demand.**  The state `initial_state policy` that
a pull is published in is open (a completer takes it) exactly when the policy is not on-demand.

NOT said: the state `Full` is published in is that of a pull a command completes at once. -/
def ANewPullIsOpenUnlessOnDemand : Prop :=
  ∀ policy, initial_state policy ⦃ published =>
    is_open published.asState ⦃ taken => taken = true ↔ ¬ policy = Policy.OnDemand ⦄ ⦄

/-- **A new pull keeps its policy.**  The policy that `pull_policy` reads from the state a pull is
published in is on-demand exactly when the pull's policy was: a progressive pull is never
published as an on-demand one, or the reverse.

NOT said: what a later command does to the pull (see `join`, `whole_asked`). -/
def ANewPullKeepsItsPolicy : Prop :=
  ∀ policy, initial_state policy ⦃ published =>
    pull_policy published.asState ⦃ read => read = Policy.OnDemand ↔ policy = Policy.OnDemand ⦄ ⦄

/-- **A pull that meets one in progress changes nothing.**  When a pull of any policy finds the
pull of its image queued, running, waiting for space or on-demand, `join` answers "no new state":
the first pull's policy and state stay, so a progressive pull never makes an on-demand pull
completable, an on-demand pull never stops a progressive one, and a container (which has no
`join`) changes nothing either.

NOT said: that the shell obeys the answer (see the index). -/
def AJoinNeverChangesAPullInProgress : Prop :=
  ∀ there policy, (there = State.Queued ∨ there = State.Running ∨ there = State.WaitingForSpace ∨
      there = State.OnDemand) →
    join there policy ⦃ next => next = none ⦄

/-- **A pull that waits for credentials is opened again, whatever the new policy.**  The command
that completes it was the one that opened it, so the new pull, even an on-demand one, opens it:
`join` answers `Queued`.

NOT said: that the credentials of the new pull are good. -/
def AJoinOpensAPullThatWaitsForCredentials : Prop :=
  ∀ policy, join State.NeedsCredentials policy ⦃ next => next = some Open.Queued ⦄

/-- **A failed or cancelled pull starts over as the new pull says.**  For a pull that `stopped`
(failed or cancelled), `join` answers the state a new pull of the policy is published in
(`initial_state`): queued for full and progressive, on-demand for on-demand.

NOT said: that a failure that retrying cannot fix does not fail again. -/
def AJoinStartsOverWhatStopped : Prop :=
  ∀ stopped policy, (stopped = State.Failed ∨ stopped = State.Cancelled) →
    join stopped policy ⦃ next => initial_state policy ⦃ fresh => next = some fresh ⦄ ⦄

/-- **What a command that wants the whole image does.**  A pull without `--lazy`, `image complete`
and a run without `--lazy` call `whole_asked` on the state of the pull: the answer is `Refused`
exactly for a cancelled pull; `Goes` (nothing to do) only when a completer takes the pull
already; and `Reopen` for every other state, an on-demand one among them.  So after the command
the pull is taken by a completer, or the command has failed.

NOT said: that the completer then finishes the pull. -/
def TheWholeImageIsAskedFor : Prop :=
  ∀ state, whole_asked state ⦃ answer =>
    (answer = Asked.Refused ↔ state = State.Cancelled) ∧
    (answer = Asked.Goes → is_open state ⦃ taken => taken = true ⦄) ∧
    (answer = Asked.Reopen ↔ (¬ state = State.Cancelled ∧ is_open state ⦃ taken => taken = false ⦄)) ⦄

/-- **A run without a lazy policy completes first.**  A container asked with `--lazy=full`, or
without `--lazy`, completes the pull in progress before it runs; one with progressive or on-demand
runs on the pull as it is, whatever the pull's policy.

NOT said: that the completion succeeds. -/
def ARunWithoutLazyCompletesFirst : Prop :=
  ∀ requested, run_on requested ⦃ run => run = Run.CompleteFirst ↔ requested = Policy.Full ⦄

/-- **When the engine notes another policy.**  `run_differs pull requested` is true exactly when
exactly one of the pull's policy and the container's is on-demand: a progressive container on an
on-demand pull, or an on-demand container on a progressive pull.

NOT said: that the note is shown, or what the note says. -/
def TheNoteOfAnotherPolicy : Prop :=
  ∀ pull requested, run_differs pull requested ⦃ differs =>
    differs = true ↔ ((pull = Policy.OnDemand ∧ ¬ requested = Policy.OnDemand) ∨
                      (¬ pull = Policy.OnDemand ∧ requested = Policy.OnDemand)) ⦄

/-- **The program ahead of a container.**  For a pull in `state`, the policy `pull_policy state`
allows the fetch of the program of a container being created (and what its loader reads) exactly
when the pull is not on-demand.

NOT said: that the program is the one the container runs. -/
def TheProgramIsFetchedAheadOnlyOfAPullThatIsNotOnDemand : Prop :=
  ∀ state, pull_policy state ⦃ policy =>
    may_fetch policy Reason.Program ⦃ allowed => allowed = true ↔ ¬ state = State.OnDemand ⦄ ⦄

/-- **An unreadable state is a progressive pull's.**  `known_policy` of a pull whose state could
not be read (`none`) is progressive; of one that was read it is `pull_policy` of its state.  The
program ahead of a container and the window of a layer both go through it, so they agree.

NOT said: when a state cannot be read. -/
def AnUnreadableStateIsProgressive : Prop :=
  known_policy none ⦃ policy => policy = Policy.Progressive ⦄ ∧
  ∀ state, known_policy (some state) ⦃ policy => pull_policy state ⦃ same => policy = same ⦄ ⦄

/-- **The window of a layer.**  Given the states of the pulls that name a layer (`none`: a state
that could not be read), `layer_window` (the loop over them) says "no window" exactly when every
one of them is on-demand (an empty list included).  The loop asks `may_fetch` for the `Window`
reason of each pull's policy, so the table and the window agree.  So a layer that a progressive
pull names keeps the files that follow a miss, and one that only on-demand pulls name fetches the
file read, alone.

NOT said: that a pull's state is read truthfully. -/
def TheWindowOfALayer : Prop :=
  ∀ pulls : Slice (Option State), layer_window pulls ⦃ window =>
    window = false ↔ ∀ pull ∈ pulls.val, pull = some State.OnDemand ⦄

/-- **An on-demand pull gives a layer no window and takes none away.**  The window `window_after`
answers for a layer an on-demand pull names is the one the layer had (`kept`).

NOT said: where `kept` comes from. -/
def AnOnDemandPullGivesNoWindow : Prop :=
  ∀ kept, window_after Policy.OnDemand kept ⦃ window => window = kept ⦄

/-- **A progressive pull gives a layer the window.**  Whatever the layer had before.

NOT said: how large the window is (`[pull] lazy_window_files`). -/
def AProgressivePullGivesTheWindow : Prop :=
  ∀ kept, window_after Policy.Progressive kept ⦃ window => window = true ⦄

end LazyPolicyCore
