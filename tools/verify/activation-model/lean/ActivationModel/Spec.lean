-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of the serve loop of a service (`serve_loop_refusing`
-- of crates/content/src/activation.rs), in words and in statements, with no proof.  This
-- is the file a reviewer reads; the machine is in Model.lean, the proofs in Claims.lean.
--
-- Why it is needed: a service leaves when it has been idle for `after`.  It must not leave
-- while a connection is served or while a `Keep` (work of the service that is not a
-- connection, such as the completion of a lazy pull) is alive.  The loop computes a deadline,
-- sleeps on a `select!`, and when the sleep ends it computes the deadline AGAIN and leaves
-- only if that is due.  Other tasks, on other threads, change the state meanwhile.  The
-- claims say, for EVERY order of those steps, when the loop can leave with something alive.
--
-- Read before this file: the doc comments of `Activity`, `Keep`, `IdleExit` and the
-- loop in the code, and Model.lean.
--
-- Index.  What each claim is about:
--   Connections   NoExitWhileServed
--   Keeps         AKeepIsOnlyLostInTheWindow, TheWindowIsReal, TheFirstWaitIgnoresKeeps
--
-- Assumed (the model is not the code, and these are what the code must keep):
--   - the model has the steps of the code: a `Notify` stores ONE permit when nobody
--     waits (`notify_one`), and `notified()` takes it at its first poll (the permit
--     decides only whether the loop looks again; the exit rests on the new deadline, so the
--     claims below do not use it); the `select!` polls its branches in the order
--     written (`biased;`), as separate steps (a multi-threaded runtime can run other tasks
--     between them);
--   - `IdleExit::deadline` reads the state in one step (in the code it reads `active`,
--     `kept` and `last` one after the other; `Keep::drop` and `Busy::drop` write `last`
--     BEFORE they lower the count, so a reader that sees the count at 0 reads a `last`
--     that is not older than that end: the stale `last` of an earlier version is gone, and
--     the model has the new order, so it has no claim of it);
--   - connections are counted only by the loop itself (`Busy::new` runs inside the accept
--     branch, as `take` is called there); `Busy::drop` writes `last` before it lowers the
--     count, so it is one step;
--   - a connection is not "served" before the loop took it: one that arrives after the
--     poll of the accepting is taken by the exit path (the queue is read under the lock
--     of the socket), which the model does not follow;
--   - draining (`stop_accepting`) and the errors of `accept` are not modelled: they leave
--     the loop, they never keep it.
--
-- Not claimed: that the exit path serves what was queued; the lazy pull; the lock of the
-- socket; that the real tokio is the `Notify` of the model; wall-clock time (a step
-- `tick` is any amount of time).
--
-- Notation: `∀ x, P` is "for every x, P"; `∃` "there is"; `∧` "and"; `∨` "or"; `→` "if
-- ... then"; `¬` "not"; `Reach cfg s` is "a run of the loop of the service `cfg` can be
-- in the state `s`"; `s.kept` is the field `kept` of `s`; `s.stage = .exited` is "the
-- loop broke".
import ActivationModel.Model

namespace ActivationModel

/-! ## Connections -/

/-- Whenever the loop has left, no connection was being served: the loop leaves only with
a deadline, a deadline exists only when no connection is served, and only the loop adds
one.  It does NOT say that a connection that is queued, not yet accepted, is served. -/
def NoExitWhileServed : Prop :=
  ∀ cfg s, Reach cfg s → s.stage = .exited → s.active = 0

/-! ## Keeps -/

/-- When the loop has left with a `Keep` alive, one of two things holds: the `Keep` was
taken after the deadline was computed for the last time, the one that decided to break
(`late`: the gap to the break has no await, so only a thread running in parallel can be
in it, and the model does not tell it from after the break); or the service is a `last`
one that served nothing yet (its first wait is `after` from the start, whatever is kept:
`IdleExit::deadline`).  So a `Keep` taken before the last computation is never lost.  It
does NOT say that a late `Keep` is lost (the next claim shows that it can be). -/
def AKeepIsOnlyLostInTheWindow : Prop :=
  ∀ cfg s, Reach cfg s → s.stage = .exited → 0 < s.kept →
    s.late = true ∨ (cfg.last = true ∧ s.served = false)

/-- The window is real (the R4 of the issue, now only the gap above): for a service with
`after` = 1 that is not `last`, a run exists in which the loop decides to break, a `Keep`
is taken, and the loop is gone with that `Keep` alive. -/
def TheWindowIsReal : Prop :=
  ∃ s, Reach { last := false, after := 1 } s ∧ s.stage = .exited ∧ 0 < s.kept ∧
    s.late = true

/-- A `last` service that served no connection yet leaves at `after` with a `Keep`
alive, whatever happened before (no window needed): `IdleExit::deadline` does not look at
`kept` in that case.  A question for the owner, not a proved fault. -/
def TheFirstWaitIgnoresKeeps : Prop :=
  ∃ s, Reach { last := true, after := 1 } s ∧ s.stage = .exited ∧ 0 < s.kept ∧
    s.late = false ∧ s.served = false

end ActivationModel
